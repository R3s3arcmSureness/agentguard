// Package sandbox isolates tool / code execution requested by an Agent.
//
// This MVP provides a userspace runner: command allowlisting, a working-dir
// jail, environment scrubbing, and a hard timeout. It defines a Sandbox
// interface so stronger backends (gVisor, Firecracker microVM, WASM runtime,
// container) can be added later without changing callers.
package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"agentguard/internal/config"
)

// maxSandboxOutput bounds stdout+stderr so a runaway command cannot exhaust
// host memory. The combined stream is capped; exceeding the limit terminates
// the run with an error.
const maxSandboxOutput = 10 << 20 // 10 MiB

// Request describes a command an Agent wants to execute.
type Request struct {
	Command string
	Args    []string
	Stdin   []byte
}

// Result is the outcome of a sandboxed execution.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	Killed   bool // true if terminated by the timeout
}

// Sandbox executes untrusted commands under isolation.
type Sandbox interface {
	Run(ctx context.Context, req Request) (*Result, error)
	// Backend names the isolation mechanism, e.g. "process-jail".
	Backend() string
}

// ProcessSandbox is the built-in userspace isolation backend.
type ProcessSandbox struct {
	cfg config.SandboxConfig
}

// New builds the default sandbox from config.
func New(cfg config.SandboxConfig) *ProcessSandbox {
	return &ProcessSandbox{cfg: cfg}
}

// Backend implements Sandbox.
func (s *ProcessSandbox) Backend() string { return "process-jail" }

// Check reports whether command would be permitted by the sandbox allowlist,
// returning nil if allowed and a descriptive error otherwise. It performs no
// execution and has no side effects, so a passive proxy can use it as a policy
// gate: intercepted tool-call commands that fail Check are refused before the
// Agent runs them. The empty-allowlist deny-by-default rule applies.
func (s *ProcessSandbox) Check(command string) error {
	if !s.allowed(command) {
		return fmt.Errorf("command %q is not in the sandbox allowlist", command)
	}
	return nil
}

// Run implements Sandbox with allowlist + workdir jail + timeout.
func (s *ProcessSandbox) Run(ctx context.Context, req Request) (*Result, error) {
	if !s.cfg.Enabled {
		return nil, fmt.Errorf("sandbox disabled")
	}
	if !s.allowed(req.Command) {
		return nil, fmt.Errorf("command %q is not in the sandbox allowlist", req.Command)
	}

	timeout := time.Duration(s.cfg.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, req.Command, req.Args...)
	if s.cfg.WorkDir != "" {
		cmd.Dir = s.cfg.WorkDir
	}
	// Scrub environment: only pass a minimal, safe set.
	cmd.Env = []string{"PATH=" + safePath()}
	if len(req.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(req.Stdin)
	}
	stdout := &cappedWriter{limit: maxSandboxOutput}
	stderr := &cappedWriter{limit: maxSandboxOutput}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	if errors.Is(err, errOutputLimit) {
		return &Result{
			Stdout:   stdout.buf.Bytes(),
			Stderr:   stderr.buf.Bytes(),
			ExitCode: -1,
			Killed:   true,
		}, fmt.Errorf("sandbox output exceeded %d bytes", maxSandboxOutput)
	}
	res := &Result{
		Stdout:   stdout.buf.Bytes(),
		Stderr:   stderr.buf.Bytes(),
		Killed:   ctx.Err() == context.DeadlineExceeded || ctx.Err() == context.Canceled,
		ExitCode: -1,
	}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	if res.Killed {
		cause := "timeout"
		if ctx.Err() == context.Canceled {
			cause = "cancelled"
		}
		return res, fmt.Errorf("sandbox %s after %s", cause, timeout)
	}
	if err != nil {
		// Non-zero exit is reported via ExitCode, not as a Go error.
		if _, ok := err.(*exec.ExitError); !ok {
			return res, err
		}
	}
	return res, nil
}

func (s *ProcessSandbox) allowed(cmd string) bool {
	if len(s.cfg.AllowedCmds) == 0 {
		return false // deny-by-default: empty allowlist blocks everything
	}
	// Reject commands that contain a path separator: the sandbox resolves
	// bare executable names through a trusted PATH; an absolute or relative
	// path would bypass that resolution and a "python" allowlist entry must
	// not let an Agent execute /tmp/evil/python.
	if strings.ContainsAny(cmd, "/\\") {
		return false
	}
	base := strings.ToLower(filepath.Base(cmd))
	base = strings.TrimSuffix(base, ".exe")
	for _, a := range s.cfg.AllowedCmds {
		if strings.EqualFold(strings.TrimSuffix(a, ".exe"), base) {
			return true
		}
	}
	return false
}

// errOutputLimit is returned by cappedWriter when the per-stream cap is hit.
var errOutputLimit = errors.New("sandbox output limit exceeded")

// cappedWriter buffers writes up to limit; beyond that it returns
// errOutputLimit so the run is aborted before unbounded memory growth.
type cappedWriter struct {
	buf   bytes.Buffer
	limit int
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.limit {
		return 0, errOutputLimit
	}
	return w.buf.Write(p)
}
