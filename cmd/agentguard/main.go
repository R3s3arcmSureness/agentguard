// Command agentguard is a cross-platform userspace daemon that protects AI IDE
// and Agent runtimes: it discovers managed processes and intercepts their LLM
// traffic to apply authorization, content guardrails (DLP), and audit.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"

	"agentguard/internal/config"
	"agentguard/internal/core"
	"agentguard/internal/daemon"
	"agentguard/internal/demo"
	"agentguard/internal/discovery"
	"agentguard/internal/guardrails"
	"agentguard/internal/hijack"
	"agentguard/internal/mgmt"
	"agentguard/internal/proxy"
	"agentguard/internal/sandbox"
	"agentguard/internal/updater"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = cmdRun(os.Args[2:])
	case "server":
		err = cmdServer(os.Args[2:])
	case "scan":
		err = cmdScan(os.Args[2:])
	case "sandbox":
		err = cmdSandbox(os.Args[2:])
	case "hijack":
		err = cmdHijack(os.Args[2:])
	case "control":
		err = cmdControl(os.Args[2:])
	case "demo":
		err = demo.Run()
	case "ps":
		err = cmdPS()
	case "ca":
		err = cmdCA(os.Args[2:])
	case "config":
		err = cmdConfig()
	case "update":
		err = cmdUpdate(os.Args[2:])
	case "update-keygen":
		err = cmdUpdateKeygen(os.Args[2:])
	case "update-sign":
		err = cmdUpdateSign(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Println("agentguard", version)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `agentguard — Agent runtime security daemon

usage:
  agentguard run    [-config <file>] [-data <dir>]   start the daemon (discovery + proxy)
  agentguard server [-config <file>] [-data <dir>] [-listen <addr>]  start the management console + API
  agentguard scan   [-config <file>] [file]          run guardrails over a file or stdin
  agentguard sandbox [-config <file>] -- <cmd> ...    run a command in the sandbox (allowlist+jail+timeout)
  agentguard hijack [-config <f>] [-data <d>] [-detach] -- <cmd> ...  launch a client with per-process proxy hijack
  agentguard control list                             list managed AI clients
  agentguard control kill <pid>                       terminate a managed AI client (managed PIDs only)
  agentguard demo                                     run a local end-to-end pipeline demo (no setup)
  agentguard ps                                       list currently managed AI processes
  agentguard ca     [-data <dir>] [-out <file>]      print/export the local CA cert to trust
  agentguard config                                   print the default configuration (JSON)
  agentguard update [-config <file>] [-data <dir>]    run one signed update check now (check + apply)
  agentguard update-keygen [-out <prefix>]            generate an Ed25519 signing keypair for the update server
  agentguard update-sign  -key <privfile> <file>      print the sha256 + signature for a manifest artifact
  agentguard version                                  print version
`)
}

func defaultDataDir() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ".agentguard"
	}
	return filepath.Join(dir, "agentguard")
}

func parseFlags(args []string) (map[string]string, []string) {
	flags := map[string]string{}
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) > 1 && a[0] == '-' {
			key := a[1:]
			if i+1 < len(args) {
				flags[key] = args[i+1]
				i++
			} else {
				flags[key] = ""
			}
			continue
		}
		rest = append(rest, a)
	}
	return flags, rest
}

func cmdRun(args []string) error {
	flags, _ := parseFlags(args)
	cfg, err := config.Load(flags["config"])
	if err != nil {
		return err
	}
	dataDir := flags["data"]
	if dataDir == "" {
		dataDir = defaultDataDir()
	}
	d, err := daemon.New(cfg, dataDir, version)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return d.Run(ctx)
}

// cmdServer starts the central management plane: an admin console + REST API
// where operators sign in via enterprise SSO and manage enrolled clients. The
// -listen flag overrides server.listen_addr and, when the config leaves the
// server disabled, is enough on its own to bring the console up on that address
// (so `agentguard server -listen :9000` works with an otherwise plain config).
func cmdServer(args []string) error {
	flags, _ := parseFlags(args)
	cfg, err := config.Load(flags["config"])
	if err != nil {
		return err
	}
	dataDir := flags["data"]
	if dataDir == "" {
		dataDir = defaultDataDir()
	}
	sc := cfg.Server
	if addr := flags["listen"]; addr != "" {
		sc.ListenAddr = addr
	}
	if sc.ListenAddr == "" {
		return fmt.Errorf("management server address is not set (configure server.listen_addr or pass -listen <addr>)")
	}
	srv, err := mgmt.New(sc, dataDir)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return srv.Run(ctx)
}

func cmdScan(args []string) error {
	flags, rest := parseFlags(args)
	cfg, err := config.Load(flags["config"])
	if err != nil {
		return err
	}
	var data []byte
	if len(rest) > 0 {
		data, err = os.ReadFile(rest[0])
	} else {
		data, err = io.ReadAll(os.Stdin)
	}
	if err != nil {
		return err
	}
	findings := guardrails.NewScanner(cfg.Guardrails).Scan(data)
	if len(findings) == 0 {
		fmt.Println("no findings")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CATEGORY\tRULE\tSEVERITY\tEXCERPT")
	for _, f := range findings {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", f.Category, f.Rule, f.Severity, f.Excerpt)
	}
	return tw.Flush()
}

func cmdPS() error {
	reg := discovery.NewRegistry(nil)
	if _, err := reg.Sweep(); err != nil {
		return err
	}
	return printManaged(reg.Managed())
}

func cmdCA(args []string) error {
	flags, _ := parseFlags(args)
	dataDir := flags["data"]
	if dataDir == "" {
		dataDir = defaultDataDir()
	}
	ca, err := proxy.LoadOrCreateCA(filepath.Join(dataDir, "ca"))
	if err != nil {
		return err
	}
	if out := flags["out"]; out != "" {
		if err := os.WriteFile(out, ca.CertPEM(), 0o644); err != nil {
			return err
		}
		fmt.Println("CA certificate written to", out)
		fmt.Println("Trust this certificate so the proxy can inspect HTTPS LLM traffic.")
		return nil
	}
	os.Stdout.Write(ca.CertPEM())
	return nil
}

func cmdConfig() error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(config.Default())
}

// cmdUpdate runs a single signed update check-and-apply cycle using the
// configured update settings — the same logic the daemon runs on a timer, but
// on demand so the feature can be exercised without waiting for the interval.
// If update.config_path is unset it defaults to the -config file so `update
// -config myconf.json` refreshes that same file.
func cmdUpdate(args []string) error {
	flags, _ := parseFlags(args)
	cfg, err := config.Load(flags["config"])
	if err != nil {
		return err
	}
	uc := cfg.Update
	if uc.ManifestURL == "" {
		return fmt.Errorf("update.manifest_url is not configured")
	}
	if uc.PublicKey == "" {
		return fmt.Errorf("update.public_key is not configured")
	}
	if uc.ConfigPath == "" {
		uc.ConfigPath = flags["config"]
	}
	upd, err := updater.New(uc, version, nil)
	if err != nil {
		return err
	}
	res, err := upd.Run(context.Background())
	if err != nil {
		return err
	}
	switch {
	case res.UpToDate:
		fmt.Printf("already up to date (running %s, manifest %s)\n", version, res.ManifestVersion)
	default:
		fmt.Printf("update %s applied: binary=%t config=%t\n", res.ManifestVersion, res.BinaryUpdated, res.ConfigUpdated)
		if res.RestartRequired {
			fmt.Println("restart agentguard to run the new binary")
		}
	}
	return nil
}

// cmdUpdateKeygen generates an Ed25519 signing keypair for operating an update
// server. The public key is embedded in clients (update.public_key); the
// private key stays on the server and signs artifacts. With -out <prefix> the
// keys are written to <prefix>.pub / <prefix>.key; otherwise both are printed.
func cmdUpdateKeygen(args []string) error {
	flags, _ := parseFlags(args)
	pub, priv, err := updater.GenerateKeypair()
	if err != nil {
		return err
	}
	if prefix := flags["out"]; prefix != "" {
		if err := os.WriteFile(prefix+".pub", []byte(pub+"\n"), 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(prefix+".key", []byte(priv+"\n"), 0o600); err != nil {
			return err
		}
		fmt.Printf("public key  -> %s.pub  (put in client config update.public_key)\n", prefix)
		fmt.Printf("private key -> %s.key  (keep secret on the update server)\n", prefix)
		return nil
	}
	fmt.Println("public key (client config update.public_key):")
	fmt.Println(" ", pub)
	fmt.Println("private key (keep secret on the update server):")
	fmt.Println(" ", priv)
	return nil
}

// cmdUpdateSign prints the sha256 and Ed25519 signature for a file, to be
// placed in a manifest artifact: `agentguard update-sign -key <privfile> <file>`.
// <privfile> holds the base64 private key produced by update-keygen.
func cmdUpdateSign(args []string) error {
	flags, rest := parseFlags(args)
	keyFile := flags["key"]
	if keyFile == "" || len(rest) == 0 {
		return fmt.Errorf("usage: agentguard update-sign -key <privfile> <file>")
	}
	keyData, err := os.ReadFile(keyFile)
	if err != nil {
		return fmt.Errorf("read private key: %w", err)
	}
	shaHex, sigB64, err := updater.SignFile(strings.TrimSpace(string(keyData)), rest[0])
	if err != nil {
		return err
	}
	fmt.Printf("sha256:    %s\n", shaHex)
	fmt.Printf("signature: %s\n", sigB64)
	return nil
}

// cmdSandbox runs a command through the sandbox: `agentguard sandbox
// [-config <file>] -- <command> [args...]`. This is the tool-execution entry
// point an Agent (or a policy hook) can route untrusted commands through.
func cmdSandbox(args []string) error {
	var cfgPath string
	var cmdArgs []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			cmdArgs = args[i+1:]
			break
		}
		if args[i] == "-config" && i+1 < len(args) {
			cfgPath = args[i+1]
			i++
			continue
		}
	}
	if len(cmdArgs) == 0 {
		return fmt.Errorf("usage: agentguard sandbox [-config <file>] -- <command> [args...]")
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	sb := sandbox.New(cfg.Sandbox)
	res, err := sb.Run(context.Background(), sandbox.Request{Command: cmdArgs[0], Args: cmdArgs[1:]})
	if res != nil {
		os.Stdout.Write(res.Stdout)
		os.Stderr.Write(res.Stderr)
	}
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		os.Exit(res.ExitCode)
	}
	return nil
}

// cmdHijack launches a client process with per-process proxy hijack:
// `agentguard hijack [-config <f>] [-data <d>] [-detach] -- <cmd> [args...]`.
// Only the launched process (and its children) inherit the proxy + CA-trust
// environment, so a single AI IDE/Agent is routed through AgentGuard without
// touching machine-wide settings. Without -detach it inherits stdio and waits,
// propagating the child's exit code (good for CLI agents); with -detach it
// starts the process in the background and returns its PID (good for GUI IDEs).
func cmdHijack(args []string) error {
	var cfgPath, dataDir string
	var detach bool
	var cmdArgs []string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--":
			cmdArgs = args[i+1:]
			i = len(args)
		case args[i] == "-detach":
			detach = true
		case args[i] == "-config" && i+1 < len(args):
			cfgPath = args[i+1]
			i++
		case args[i] == "-data" && i+1 < len(args):
			dataDir = args[i+1]
			i++
		}
	}
	if len(cmdArgs) == 0 {
		return fmt.Errorf("usage: agentguard hijack [-config <f>] [-data <d>] [-detach] -- <command> [args...]")
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if dataDir == "" {
		dataDir = defaultDataDir()
	}

	// Ensure the CA exists so the launched client can be pointed at it and
	// trust the proxy's MITM leaf certificates. A CA failure is non-fatal —
	// plain-HTTP traffic is still hijacked, only HTTPS interception would fail.
	caDir := filepath.Join(dataDir, "ca")
	var caCertPath string
	if _, err := proxy.LoadOrCreateCA(caDir); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not prepare CA, HTTPS interception may fail:", err)
	} else {
		caCertPath = filepath.Join(caDir, "agentguard-ca.pem")
	}

	cmd := hijack.Command(cfg.ProxyAddr, caCertPath, cmdArgs[0], cmdArgs[1:])
	if detach {
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("launch %q: %w", cmdArgs[0], err)
		}
		// Release the OS process handle so the child runs independently. On
		// Windows this closes the handle (preventing a handle leak); on Unix
		// the child is reparented to init on parent exit and cannot become a
		// zombie of this process. The PID is still valid for display.
		pid := cmd.Process.Pid
		_ = cmd.Process.Release()
		fmt.Printf("hijacked %q (pid %d) via proxy %s\n", cmdArgs[0], pid, cfg.ProxyAddr)
		return nil
	}
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	fmt.Fprintf(os.Stderr, "agentguard: hijacking %q via proxy %s\n", cmdArgs[0], cfg.ProxyAddr)
	if err := cmd.Run(); err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			os.Exit(exit.ExitCode())
		}
		return fmt.Errorf("launch %q: %w", cmdArgs[0], err)
	}
	return nil
}

// cmdControl inspects and controls managed AI client processes:
// `agentguard control list` and `agentguard control kill <pid>`. Termination is
// deliberately restricted to processes AgentGuard currently manages, so this
// cannot be used as an arbitrary process killer.
func cmdControl(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: agentguard control <list|kill <pid>>")
	}
	reg := discovery.NewRegistry(nil)
	if _, err := reg.Sweep(); err != nil {
		return fmt.Errorf("process discovery failed: %w", err)
	}
	switch args[0] {
	case "list":
		return printManaged(reg.Managed())
	case "kill":
		if len(args) < 2 {
			return fmt.Errorf("usage: agentguard control kill <pid>")
		}
		pid, err := strconv.Atoi(args[1])
		if err != nil {
			return fmt.Errorf("invalid pid %q: %w", args[1], err)
		}
		mp := reg.ManagedByPID(int32(pid))
		if mp == nil {
			return fmt.Errorf("pid %d is not a managed AI client; refusing to terminate", pid)
		}
		// Re-sweep right before termination to shrink the PID-reuse window:
		// the process must still be managed at the moment we kill it.
		if _, err := reg.Sweep(); err != nil {
			return fmt.Errorf("process discovery failed: %w", err)
		}
		if reg.ManagedByPID(int32(pid)) == nil {
			return fmt.Errorf("pid %d is no longer a managed AI client; refusing to terminate", pid)
		}
		proc, err := os.FindProcess(pid)
		if err != nil {
			return fmt.Errorf("find process %d: %w", pid, err)
		}
		if err := proc.Kill(); err != nil {
			return fmt.Errorf("terminate %s (pid %d): %w", mp.Label, pid, err)
		}
		fmt.Printf("terminated %s (%s, pid %d)\n", mp.Label, mp.Name, pid)
		return nil
	default:
		return fmt.Errorf("unknown control action %q (use list|kill)", args[0])
	}
}

// printManaged renders a table of managed processes (shared by ps and control).
func printManaged(managed []*core.ManagedProcess) error {
	if len(managed) == 0 {
		fmt.Println("no managed AI IDE / Agent processes found")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PID\tKIND\tLABEL\tPROCESS")
	for _, mp := range managed {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", mp.PID, mp.Kind, mp.Label, mp.Name)
	}
	return tw.Flush()
}
