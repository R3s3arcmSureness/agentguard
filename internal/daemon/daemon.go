// Package daemon wires all modules together and runs the long-lived service:
// a process-discovery loop plus the interception proxy.
package daemon

import (
	"context"
	"log"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"agentguard/internal/audit"
	"agentguard/internal/config"
	"agentguard/internal/control"
	"agentguard/internal/discovery"
	"agentguard/internal/guardrails"
	"agentguard/internal/pipeline"
	"agentguard/internal/policy"
	"agentguard/internal/proxy"
	"agentguard/internal/sandbox"
	"agentguard/internal/updater"
	"agentguard/internal/vault"
)

// Daemon is the assembled AgentGuard service.
type Daemon struct {
	cfg      *config.Config
	dataDir  string
	reg      *discovery.Registry
	auditLog *audit.Logger
	vault    *vault.Vault
	server   *http.Server
	updater  *updater.Updater // nil when auto-update is disabled
	control  *control.Client  // nil when central management is disabled
}

// New assembles a Daemon from config and a data directory (for CA storage).
// version is the running binary's version, used by the auto-update client to
// decide whether a manifest offers a newer release.
func New(cfg *config.Config, dataDir, version string) (*Daemon, error) {
	auditLog, err := audit.New(cfg.Audit)
	if err != nil {
		return nil, err
	}
	reg := discovery.NewRegistry(nil)
	pol := policy.New(cfg.Policy)
	scanner := guardrails.NewScanner(cfg.Guardrails)

	// Reversible redaction persists token<->value mappings in a local SQLite
	// vault under the data dir. Opened only when enabled so a plain deployment
	// pays no storage cost.
	var vlt *vault.Vault
	if cfg.Guardrails.Enabled && cfg.Guardrails.Reversible {
		vlt, err = vault.Open(filepath.Join(dataDir, "vault.db"))
		if err != nil {
			auditLog.Close()
			return nil, err
		}
	}
	sb := sandbox.New(cfg.Sandbox)
	pipe := pipeline.New(cfg, pol, scanner, auditLog, vlt, sb)

	ca, err := proxy.LoadOrCreateCA(filepath.Join(dataDir, "ca"))
	if err != nil {
		if vlt != nil {
			vlt.Close()
		}
		auditLog.Close()
		return nil, err
	}
	px := proxy.New(cfg, pipe, reg, ca)

	// Auto-update client is optional and opt-in. Build it here so a bad public
	// key / config fails at startup rather than silently at the first check.
	var upd *updater.Updater
	if cfg.Update.Enabled {
		upd, err = updater.New(cfg.Update, version, auditLog)
		if err != nil {
			if vlt != nil {
				vlt.Close()
			}
			auditLog.Close()
			return nil, err
		}
	}

	// Central management control channel is optional and opt-in. Build it here
	// so a bad public key fails at startup rather than at the first pull.
	var ctl *control.Client
	if cfg.Control.Enabled {
		ctl, err = control.New(cfg.Control, dataDir, version, auditLog)
		if err != nil {
			if vlt != nil {
				vlt.Close()
			}
			auditLog.Close()
			return nil, err
		}
	}

	return &Daemon{
		cfg:      cfg,
		dataDir:  dataDir,
		reg:      reg,
		auditLog: auditLog,
		vault:    vlt,
		updater:  upd,
		control:  ctl,
		server: &http.Server{
			Addr:    cfg.ProxyAddr,
			Handler: px,
			// Bound the wait for request headers so slow/half-open clients do
			// not tie up server goroutines. No ReadTimeout/WriteTimeout: bodies
			// may be large uploads and responses may be long-lived SSE streams.
			ReadHeaderTimeout: 15 * time.Second,
		},
	}, nil
}

// Run starts the discovery loop and proxy, blocking until ctx is cancelled.
func (d *Daemon) Run(ctx context.Context) error {
	// Use an internal cancellable context so a proxy startup error can stop
	// background goroutines before returning, and so shared resources are only
	// closed after every goroutine has exited.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	defer d.auditLog.Close()
	if d.vault != nil {
		defer d.vault.Close()
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.discoveryLoop(ctx)
	}()
	if d.updater != nil {
		// Clear any leftover from a prior binary update that could not be
		// removed while the old image was still running (notably on Windows).
		updater.CleanupStale()
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.updateLoop(ctx)
		}()
	}
	if d.control != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.control.Run(ctx)
		}()
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("agentguard: interception proxy listening on %s", d.cfg.ProxyAddr)
		if err := d.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
		shutdownCtx, sc := context.WithTimeout(context.Background(), 5*time.Second)
		defer sc()
		runErr = d.server.Shutdown(shutdownCtx)
	case err := <-errCh:
		runErr = err
		// The listening socket may still be open; close it so the goroutine
		// exits and wg.Wait does not hang.
		_ = d.server.Close()
	}

	cancel()
	wg.Wait()
	return runErr
}

func (d *Daemon) discoveryLoop(ctx context.Context) {
	interval := time.Duration(d.cfg.DiscoveryInterval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	sweep := func() {
		fresh, err := d.reg.Sweep()
		if err != nil {
			log.Printf("agentguard: discovery sweep failed: %v", err)
			return
		}
		for _, mp := range fresh {
			d.auditLog.Emit(audit.Event{
				Time:     time.Now(),
				Event:    "process.discovered",
				Severity: "info",
				Process:  mp.Label,
				PID:      mp.PID,
				Reason:   "managed " + mp.Kind + " process detected: " + mp.Name,
			})
		}
	}
	sweep()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sweep()
		}
	}
}

// updateLoop periodically runs the auto-update client. A failed check is logged
// (and audited by the updater) but never stops the loop, so a transient network
// or server error does not permanently disable updates.
func (d *Daemon) updateLoop(ctx context.Context) {
	interval := time.Duration(d.cfg.Update.IntervalHours) * time.Hour
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	check := func() {
		res, err := d.updater.Run(ctx)
		if err != nil {
			log.Printf("agentguard: update check failed: %v", err)
			return
		}
		if res.RestartRequired {
			log.Printf("agentguard: updated to %s — restart to run the new binary", res.ManifestVersion)
		}
	}
	check()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			check()
		}
	}
}
