package pipeline

import (
	"testing"

	"agentguard/internal/config"
	"agentguard/internal/core"
)

func TestProcessResponseBlocksSecret(t *testing.T) {
	cfg := config.Default() // OnSecret = block
	p := newTestPipeline(cfg)
	in := &core.Interaction{
		Direction: "response",
		Endpoint:  "api.openai.com",
		Body:      []byte("here is the key sk-abcdefghijklmnopqrstuvwxyz012345"),
	}
	v := p.ProcessResponse(in)
	if v.Action != core.ActionBlock {
		t.Fatalf("expected block for secret in response, got %s (%s)", v.Action, v.Reason)
	}
}

func TestProcessResponseRedactsPII(t *testing.T) {
	cfg := config.Default() // OnPII = redact
	p := newTestPipeline(cfg)
	in := &core.Interaction{
		Direction: "response",
		Endpoint:  "api.openai.com",
		Body:      []byte("contact me at bob@example.com"),
	}
	v := p.ProcessResponse(in)
	if v.Action != core.ActionRedact {
		t.Fatalf("expected redact for PII in response, got %s", v.Action)
	}
	if len(v.Redacted) == 0 {
		t.Fatalf("expected redacted response body")
	}
}

func TestCheckToolsDenied(t *testing.T) {
	cfg := config.Default()
	cfg.Policy.Rules = []config.PolicyRule{
		{Name: "deny-shell", Process: "*", Endpoint: "*", Tool: "run_shell", Effect: "deny"},
	}
	p := newTestPipeline(cfg)
	in := &core.Interaction{Direction: "response", Endpoint: "api.openai.com"}
	ok, reason := p.CheckTools(in, []string{"read_file", "run_shell"})
	if ok {
		t.Fatalf("expected run_shell to be denied")
	}
	if reason == "" {
		t.Fatalf("expected a denial reason")
	}
}

func TestCheckToolsAllowed(t *testing.T) {
	cfg := config.Default() // DefaultEffect = allow
	p := newTestPipeline(cfg)
	in := &core.Interaction{Direction: "response", Endpoint: "api.openai.com"}
	ok, reason := p.CheckTools(in, []string{"read_file", "search"})
	if !ok {
		t.Fatalf("expected tools to be allowed, got denial: %s", reason)
	}
}
