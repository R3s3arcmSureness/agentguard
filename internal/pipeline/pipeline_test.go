package pipeline

import (
	"bytes"
	"testing"

	"agentguard/internal/config"
	"agentguard/internal/core"
	"agentguard/internal/guardrails"
	"agentguard/internal/llm"
	"agentguard/internal/policy"
	"agentguard/internal/sandbox"
	"agentguard/internal/vault"
)

func newTestPipeline(cfg *config.Config) *Pipeline {
	return New(cfg, policy.New(cfg.Policy), guardrails.NewScanner(cfg.Guardrails), nil, nil, nil)
}

func TestSecretBlocks(t *testing.T) {
	cfg := config.Default()
	p := newTestPipeline(cfg)
	in := &core.Interaction{Endpoint: "api.openai.com", Body: []byte("key sk-abcdefghijklmnopqrstuvwxyz012345")}
	v := p.Process(in)
	if v.Action != core.ActionBlock {
		t.Fatalf("expected block for secret, got %s (%s)", v.Action, v.Reason)
	}
}

func TestPIIRedacts(t *testing.T) {
	cfg := config.Default() // OnPII = redact
	p := newTestPipeline(cfg)
	in := &core.Interaction{Endpoint: "api.openai.com", Body: []byte("email a@b.com only")}
	v := p.Process(in)
	if v.Action != core.ActionRedact {
		t.Fatalf("expected redact for PII, got %s", v.Action)
	}
	if len(v.Redacted) == 0 {
		t.Fatalf("expected redacted body")
	}
}

func TestPolicyBlockBeforeGuardrails(t *testing.T) {
	cfg := config.Default()
	cfg.Policy.Rules = []config.PolicyRule{
		{Name: "deny-all", Process: "*", Endpoint: "api.openai.com", Tool: "*", Effect: "deny"},
	}
	p := newTestPipeline(cfg)
	in := &core.Interaction{Endpoint: "api.openai.com", Body: []byte("hello")}
	v := p.Process(in)
	if v.Action != core.ActionBlock {
		t.Fatalf("expected policy block, got %s", v.Action)
	}
}

func TestCleanBodyAllowed(t *testing.T) {
	cfg := config.Default()
	p := newTestPipeline(cfg)
	in := &core.Interaction{Endpoint: "api.openai.com", Body: []byte("just a normal coding question")}
	v := p.Process(in)
	if v.Action != core.ActionAllow {
		t.Fatalf("expected allow, got %s (%s)", v.Action, v.Reason)
	}
}

// TestReversibleRedactionRoundTrip verifies that an outbound PII value is
// replaced with a vault token that is not the original, and that a response
// echoing that token is restored to the original value for the trusted Agent.
func TestReversibleRedactionRoundTrip(t *testing.T) {
	cfg := config.Default() // OnPII = redact, Reversible = true
	vlt, err := vault.Open(t.TempDir() + "/vault.db")
	if err != nil {
		t.Fatalf("vault.Open: %v", err)
	}
	defer vlt.Close()
	p := New(cfg, policy.New(cfg.Policy), guardrails.NewScanner(cfg.Guardrails), nil, vlt, nil)

	email := "alice@example.com"
	req := &core.Interaction{Direction: "request", Endpoint: "api.openai.com", Body: []byte("contact " + email)}
	v := p.Process(req)
	if v.Action != core.ActionRedact {
		t.Fatalf("expected redact, got %s", v.Action)
	}
	if string(v.Redacted) == string(req.Body) || bytes.Contains(v.Redacted, []byte(email)) {
		t.Fatalf("outbound body still contains original: %q", v.Redacted)
	}

	// The response echoes the tokenized body back; restore must yield the original.
	restored := p.RestoreResponse(v.Redacted)
	if !bytes.Contains(restored, []byte(email)) {
		t.Fatalf("restore did not recover original email: %q", restored)
	}
}

// TestSandboxToolCommandGate verifies command-execution tool calls are refused
// when the command is outside the sandbox allowlist and allowed when inside it.
func TestSandboxToolCommandGate(t *testing.T) {
	cfg := config.Default()
	cfg.Sandbox.Enabled = true
	cfg.Sandbox.AllowedCmds = []string{"git"}
	sb := sandbox.New(cfg.Sandbox)
	p := New(cfg, policy.New(cfg.Policy), guardrails.NewScanner(cfg.Guardrails), nil, nil, sb)

	in := &core.Interaction{Direction: "response", Endpoint: "api.openai.com"}

	if ok, _ := p.CheckToolCommands(in, []llm.ToolCommand{{Tool: "run_shell", Command: "rm"}}); ok {
		t.Fatalf("expected disallowed command to be refused")
	}
	if ok, why := p.CheckToolCommands(in, []llm.ToolCommand{{Tool: "run_shell", Command: "git"}}); !ok {
		t.Fatalf("expected allowlisted command to pass, got refusal: %s", why)
	}
}
