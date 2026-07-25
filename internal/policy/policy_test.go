package policy

import (
	"testing"

	"agentguard/internal/config"
)

func TestGlobMatch(t *testing.T) {
	cases := []struct {
		pattern, s string
		want       bool
	}{
		{"*", "anything", true},
		{"", "anything", true},
		{"cursor", "cursor", true},
		{"cursor", "Cursor", true},
		{"*.openai.com", "api.openai.com", true},
		{"api.*", "api.anthropic.com", true},
		{"*volces*", "ark.cn-beijing.volces.com", true},
		{"api.openai.com", "api.anthropic.com", false},
		{"claude", "cursor", false},
	}
	for _, c := range cases {
		if got := globMatch(c.pattern, c.s); got != c.want {
			t.Errorf("globMatch(%q,%q)=%v want %v", c.pattern, c.s, got, c.want)
		}
	}
}

func TestEvaluateDenyRule(t *testing.T) {
	eng := New(config.PolicyConfig{
		Enabled:       true,
		DefaultEffect: "allow",
		Rules: []config.PolicyRule{
			{Name: "block-openai-from-cursor", Process: "Cursor", Endpoint: "api.openai.com", Tool: "*", Effect: "deny"},
		},
	})
	if d := eng.Evaluate(Request{Process: "Cursor", Endpoint: "api.openai.com"}); d.Allowed {
		t.Errorf("expected deny, got %+v", d)
	}
	if d := eng.Evaluate(Request{Process: "Trae", Endpoint: "api.openai.com"}); !d.Allowed {
		t.Errorf("expected allow (default) for Trae, got %+v", d)
	}
}

func TestDefaultDeny(t *testing.T) {
	eng := New(config.PolicyConfig{Enabled: true, DefaultEffect: "deny"})
	if d := eng.Evaluate(Request{Process: "X", Endpoint: "y"}); d.Allowed {
		t.Errorf("expected default-deny, got %+v", d)
	}
}
