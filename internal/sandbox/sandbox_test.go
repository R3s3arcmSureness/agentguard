package sandbox

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"agentguard/internal/config"
)

// echoCmd returns a command + args that print "hello" on stdout and exit 0,
// portable across the OSes the test runs on.
func echoCmd() (string, []string) {
	if runtime.GOOS == "windows" {
		return "cmd", []string{"/c", "echo hello"}
	}
	return "echo", []string{"hello"}
}

func TestSandboxAllowlistDenies(t *testing.T) {
	cfg := config.SandboxConfig{Enabled: true, TimeoutSec: 10, AllowedCmds: []string{"python"}}
	sb := New(cfg)
	cmd, args := echoCmd()
	_, err := sb.Run(context.Background(), Request{Command: cmd, Args: args})
	if err == nil {
		t.Fatalf("expected allowlist denial for %q, got nil error", cmd)
	}
	if !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("expected allowlist error, got %v", err)
	}
}

func TestSandboxEmptyAllowlistDeniesAll(t *testing.T) {
	cfg := config.SandboxConfig{Enabled: true, TimeoutSec: 10, AllowedCmds: nil}
	sb := New(cfg)
	cmd, args := echoCmd()
	if _, err := sb.Run(context.Background(), Request{Command: cmd, Args: args}); err == nil {
		t.Fatalf("expected empty allowlist to deny everything")
	}
}

func TestSandboxDisabled(t *testing.T) {
	sb := New(config.SandboxConfig{Enabled: false})
	if _, err := sb.Run(context.Background(), Request{Command: "echo"}); err == nil {
		t.Fatalf("expected error when sandbox disabled")
	}
}

func TestSandboxRunsAllowedCommand(t *testing.T) {
	cmd, args := echoCmd()
	base := cmd
	cfg := config.SandboxConfig{Enabled: true, TimeoutSec: 10, AllowedCmds: []string{base}}
	sb := New(cfg)
	res, err := sb.Run(context.Background(), Request{Command: cmd, Args: args})
	if err != nil {
		t.Fatalf("expected allowed command to run, got %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("expected exit 0, got %d (stderr: %s)", res.ExitCode, res.Stderr)
	}
	if !strings.Contains(string(res.Stdout), "hello") {
		t.Fatalf("expected stdout to contain 'hello', got %q", res.Stdout)
	}
}

func TestSandboxBackend(t *testing.T) {
	if b := New(config.SandboxConfig{}).Backend(); b != "process-jail" {
		t.Fatalf("Backend() = %q, want process-jail", b)
	}
}

func TestCappedWriter(t *testing.T) {
	w := &cappedWriter{limit: 10}
	if n, err := w.Write([]byte("hello")); err != nil || n != 5 {
		t.Fatalf("write within limit: n=%d err=%v", n, err)
	}
	if _, err := w.Write([]byte("world!!!")); err != errOutputLimit {
		t.Fatalf("expected errOutputLimit, got %v", err)
	}
}
