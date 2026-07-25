// Package control implements the client side of AgentGuard's central management
// plane (Phase 3). When enabled, a daemon periodically calls home to a
// management server to register once, send heartbeats, and pull its assigned
// configuration. Pulled configs are verified against the server's Ed25519
// signature (when a public key is configured) and validated before being
// atomically written over the local config file.
//
// The model is pull-only: clients dial out, so nothing needs to reach a client
// behind NAT. It is entirely opt-in via config.ControlConfig.
package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"agentguard/internal/audit"
	"agentguard/internal/config"
	"agentguard/internal/core"
	"agentguard/internal/signing"
)

// maxRespBytes bounds a server response body.
const maxRespBytes = 8 << 20 // 8 MiB

// state is the small persisted identity a client keeps across restarts.
type state struct {
	ClientID           string `json:"client_id"`
	ClientToken        string `json:"client_token"`
	LastAppliedVersion int64  `json:"last_applied_version"`
}

// Client is the call-home control channel.
type Client struct {
	cfg      config.ControlConfig
	version  string
	statePath string
	pubKey   ed25519.PublicKey // nil = accept unsigned config (no verification)
	http     *http.Client
	audit    *audit.Logger // may be nil
	st       state
}

// enrollRequest/Response, heartbeat*, configResponse mirror the server's wire
// format in internal/mgmt/api.go.
type enrollRequest struct {
	EnrollToken string `json:"enroll_token"`
	Hostname    string `json:"hostname"`
	Platform    string `json:"platform"`
	Version     string `json:"version"`
}
type enrollResponse struct {
	ClientID    string `json:"client_id"`
	ClientToken string `json:"client_token"`
}
type heartbeatRequest struct {
	ClientID    string `json:"client_id"`
	ClientToken string `json:"client_token"`
	Version     string `json:"version"`
}
type heartbeatResponse struct {
	PolicyVersion   int64 `json:"policy_version"`
	ConfigAvailable bool  `json:"config_available"`
}
type configResponse struct {
	Version    int64  `json:"version"`
	ConfigJSON string `json:"config_json"`
	Signature  string `json:"signature"`
}

// New builds a control Client. It decodes the server's public key up front so a
// misconfigured key fails fast rather than at first pull.
func New(cfg config.ControlConfig, dataDir, version string, auditLog *audit.Logger) (*Client, error) {
	c := &Client{
		cfg:       cfg,
		version:   version,
		statePath: filepath.Join(dataDir, "control.json"),
		http:      &http.Client{Timeout: 30 * time.Second},
		audit:     auditLog,
	}
	if cfg.PublicKey != "" {
		pub, err := signing.ParsePublicKey(cfg.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("control public_key: %w", err)
		}
		c.pubKey = pub
	}
	if err := c.loadState(); err != nil {
		return nil, err
	}
	return c, nil
}

// Run enrolls once (if needed) then loops heartbeat+pull until ctx is cancelled.
// Transient errors are logged/audited but never stop the loop.
func (c *Client) Run(ctx context.Context) {
	interval := time.Duration(c.cfg.IntervalSec) * time.Second
	if interval <= 0 {
		interval = 60 * time.Second
	}
	if c.st.ClientID == "" {
		if err := c.enroll(ctx); err != nil {
			c.emit("control.error", core.SeverityHigh, "enroll: "+err.Error())
			log.Printf("agentguard: control enroll failed: %v", err)
		}
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	c.cycle(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.cycle(ctx)
		}
	}
}

// cycle performs one heartbeat and, if newer config is waiting, a pull.
func (c *Client) cycle(ctx context.Context) {
	if c.st.ClientID == "" {
		if err := c.enroll(ctx); err != nil {
			log.Printf("agentguard: control enroll failed: %v", err)
			return
		}
	}
	hb, err := c.heartbeat(ctx)
	if err != nil {
		// A 401 means the server no longer recognizes our identity (its DB was
		// reset, this client was deleted, or the token was rotated). Left alone
		// the client would fail every heartbeat forever, so drop the stale
		// identity and re-enroll to recover on the spot.
		if isUnauthorized(err) {
			c.emit("control.reenroll", core.SeverityMedium, "server rejected client identity; re-enrolling")
			log.Printf("agentguard: control identity rejected by server; re-enrolling")
			c.resetIdentity()
			if err := c.enroll(ctx); err != nil {
				c.emit("control.error", core.SeverityHigh, "re-enroll: "+err.Error())
				log.Printf("agentguard: control re-enroll failed: %v", err)
			}
			return
		}
		c.emit("control.error", core.SeverityMedium, "heartbeat: "+err.Error())
		log.Printf("agentguard: control heartbeat failed: %v", err)
		return
	}
	if hb.ConfigAvailable && hb.PolicyVersion > c.st.LastAppliedVersion {
		if err := c.pullConfig(ctx); err != nil {
			c.emit("control.error", core.SeverityHigh, "pull config: "+err.Error())
			log.Printf("agentguard: control config pull failed: %v", err)
		}
	}
}

// enroll registers this client with the server and persists the returned id and
// token.
func (c *Client) enroll(ctx context.Context) error {
	req := enrollRequest{
		EnrollToken: c.cfg.EnrollToken,
		Hostname:    hostname(),
		Platform:    runtime.GOOS + "/" + runtime.GOARCH,
		Version:     c.version,
	}
	var resp enrollResponse
	if err := c.postJSON(ctx, "/api/v1/enroll", req, &resp); err != nil {
		return err
	}
	if resp.ClientID == "" || resp.ClientToken == "" {
		return fmt.Errorf("server returned empty enrollment")
	}
	c.st.ClientID = resp.ClientID
	c.st.ClientToken = resp.ClientToken
	if err := c.saveState(); err != nil {
		return err
	}
	c.emit("control.enrolled", core.SeverityInfo, "registered as "+resp.ClientID)
	return nil
}

// heartbeat pings the server and reports whether config is waiting.
func (c *Client) heartbeat(ctx context.Context) (heartbeatResponse, error) {
	req := heartbeatRequest{ClientID: c.st.ClientID, ClientToken: c.st.ClientToken, Version: c.version}
	var resp heartbeatResponse
	err := c.postJSON(ctx, "/api/v1/heartbeat", req, &resp)
	return resp, err
}

// pullConfig fetches, verifies, validates, and atomically writes the assigned
// config, then records the applied version.
func (c *Client) pullConfig(ctx context.Context) error {
	url := c.endpoint("/api/v1/config") + "?client_id=" + c.st.ClientID
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.st.ClientToken)
	body, err := c.do(httpReq)
	if err != nil {
		return err
	}
	var resp configResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return fmt.Errorf("parse config response: %w", err)
	}
	if c.pubKey != nil {
		if !signing.Verify(c.pubKey, []byte(resp.ConfigJSON), resp.Signature) {
			return fmt.Errorf("config signature verification failed")
		}
	}
	// Validate before writing so a bad push cannot brick the client.
	cfg := config.Default()
	if err := json.Unmarshal([]byte(resp.ConfigJSON), cfg); err != nil {
		return fmt.Errorf("parse pushed config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("validate pushed config: %w", err)
	}
	if c.cfg.ConfigPath == "" {
		return fmt.Errorf("control.config_path is empty; nowhere to write pushed config")
	}
	if err := atomicWrite(c.cfg.ConfigPath, []byte(resp.ConfigJSON), 0o600); err != nil {
		return err
	}
	c.st.LastAppliedVersion = resp.Version
	if err := c.saveState(); err != nil {
		return err
	}
	c.emit("control.config", core.SeverityMedium,
		fmt.Sprintf("applied policy version %d to %s (restart to take effect)", resp.Version, c.cfg.ConfigPath))
	return nil
}

// postJSON POSTs body as JSON to path and decodes the response into out.
func (c *Client) postJSON(ctx context.Context, path string, body, out any) error {
	buf, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint(path), bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	data, err := c.do(req)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("parse response from %s: %w", path, err)
	}
	return nil
}

// do executes req and returns a bounded body, erroring on non-200 status.
func (c *Client) do(req *http.Request) ([]byte, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxRespBytes {
		return nil, fmt.Errorf("%s: response too large", req.URL.Path)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &statusError{
			code: resp.StatusCode,
			path: req.URL.Path,
			body: strings.TrimSpace(string(data)),
		}
	}
	return data, nil
}

// statusError is returned by do() for a non-200 HTTP response. It carries the
// status code so callers can react to specific failures — notably a 401, which
// triggers a re-enroll rather than an indefinite retry loop.
type statusError struct {
	code int
	path string
	body string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("%s: status %d: %s", e.path, e.code, e.body)
}

// isUnauthorized reports whether err is a 401 from the server, meaning our
// client identity is no longer valid.
func isUnauthorized(err error) bool {
	var se *statusError
	return errors.As(err, &se) && se.code == http.StatusUnauthorized
}

// endpoint joins the configured server URL with an API path.
func (c *Client) endpoint(path string) string {
	return strings.TrimRight(c.cfg.ServerURL, "/") + path
}

// loadState reads the persisted identity; a missing file is not an error (the
// client will enroll on first run). When an HMAC signature file exists next to
// the state file, loadState verifies it against the ClientToken before trusting
// the contents — detecting offline tampering (Zombie Agents 2026). If the sig
// is absent but state exists (upgrade from an older AgentGuard), we re-sign
// the state without rejecting it.
func (c *Client) loadState() error {
	data, err := os.ReadFile(c.statePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read control state: %w", err)
	}
	// Integrity check: verify HMAC(state, integrityKey) if sig file exists.
	sig, sigErr := os.ReadFile(c.sigPath())
	if sigErr == nil {
		key := c.integrityKey()
		if key == nil {
			// No key material at all — if a sig exists we can't verify it.
			// Treat as tampering: the sig was written by a version that had a
			// key, so we should too.
			c.emitStateTamper("integrity key unavailable, refusing state")
			return fmt.Errorf("control state integrity key missing; tampered?")
		}
		want := hmacSHA256(key, data)
		if !hmac.Equal([]byte(hex.EncodeToString(want)), bytes.TrimSpace(sig)) {
			c.emitStateTamper("HMAC mismatch on control.json")
			return fmt.Errorf("control state integrity check failed; tampered?")
		}
	} else if !os.IsNotExist(sigErr) {
		// sig file exists but can't be read — don't load blindly.
		return fmt.Errorf("read control state sig: %w", sigErr)
	}
	// Parse after integrity check passes (or no sig = backward compat).
	if err := json.Unmarshal(data, &c.st); err != nil {
		return fmt.Errorf("parse control state: %w", err)
	}
	// Backward compat: state loaded without a sig → re-sign now.
	if os.IsNotExist(sigErr) && c.st.ClientToken != "" {
		if err := c.writeSig(data); err != nil {
			log.Printf("agentguard: control state re-sign: %v", err)
		}
	}
	return nil
}

// saveState atomically persists the client identity and applied version, then
// writes an HMAC signature over the state file so offline tampering is
// detectable on the next load (Zombie Agents 2026, MCP-TDP 2026).
func (c *Client) saveState() error {
	data, err := json.MarshalIndent(c.st, "", "  ")
	if err != nil {
		return err
	}
	if err := atomicWrite(c.statePath, data, 0o600); err != nil {
		return err
	}
	return c.writeSig(data)
}

// writeSig computes and persists the HMAC signature for the given state bytes.
func (c *Client) writeSig(stateJSON []byte) error {
	key := c.integrityKey()
	if key == nil {
		if err := os.Remove(c.sigPath()); err != nil && !os.IsNotExist(err) {
			log.Printf("agentguard: control cleanup sig: %v", err)
		}
		return nil
	}
	mac := hmacSHA256(key, stateJSON)
	return atomicWrite(c.sigPath(), []byte(hex.EncodeToString(mac)), 0o600)
}

// resetIdentity clears the persisted client identity so the next cycle
// re-enrolls. It is called when the server rejects our credentials (401): the
// old id/token are useless, and a re-enroll starts fresh from version 0 so a
// newly assigned policy is pulled. A persistence failure is logged but does not
// block the in-memory reset, so recovery still proceeds this cycle.
func (c *Client) resetIdentity() {
	c.st = state{}
	if err := c.saveState(); err != nil {
		log.Printf("agentguard: control reset state failed: %v", err)
	}
}

func (c *Client) emit(event string, sev core.Severity, reason string) {
	if c.audit == nil {
		return
	}
	c.audit.Emit(audit.Event{Time: time.Now(), Event: event, Severity: sev, Reason: reason})
}

// sigPath returns the path of the HMAC signature file stored alongside the
// state file (e.g. control.json.sig).
func (c *Client) sigPath() string { return c.statePath + ".sig" }

// integrityKey returns the HMAC key used to sign control state. It is
// derived from the EnrollToken (configured once and known at both save and
// load time) rather than the ClientToken (only known after parsing state,
// which would be circular). Returns nil when no enroll token is configured;
// callers skip signing/verification in that case.
func (c *Client) integrityKey() []byte {
	if c.cfg.EnrollToken != "" {
		return []byte(c.cfg.EnrollToken)
	}
	return nil
}

// hmacSHA256 returns the HMAC-SHA-256 of data under key.
func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// emitStateTamper logs a critical integrity event when control state appears
// to have been tampered with offline.
func (c *Client) emitStateTamper(detail string) {
	c.emit("control.state_tamper", core.SeverityCritical,
		"control.json integrity violation: "+detail)
	log.Printf("agentguard: CRITICAL: %s", detail)
}

// hostname returns the local hostname, or "unknown" if it cannot be resolved.
func hostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "unknown"
	}
	return h
}

// atomicWrite writes data to a temp file in path's directory then renames it
// over path, so a reader never observes a partially written file.
func atomicWrite(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".agentguard-ctl-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}
