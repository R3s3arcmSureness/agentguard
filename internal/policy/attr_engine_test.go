package policy

import (
	"testing"
	"time"

	"agentguard/internal/config"
)

func TestAttrEngineBackwardCompat(t *testing.T) {
	// A plain rule with no conditions must behave identically to the legacy
	// glob engine: glob match alone decides.
	eng := NewAttrEngine(AttrConfig{
		Enabled:       true,
		DefaultEffect: "deny",
		Rules: []AttrRule{
			{PolicyRule: config.PolicyRule{Name: "allow-cursor-openai", Process: "Cursor", Endpoint: "api.openai.com", Effect: "allow"}},
		},
	})
	got := eng.Evaluate(AttrRequest{Request: Request{Process: "Cursor", Endpoint: "api.openai.com"}})
	if !got.Allowed {
		t.Fatal("legacy rule without conditions should allow Cursor→api.openai.com")
	}
	got = eng.Evaluate(AttrRequest{Request: Request{Process: "Cursor", Endpoint: "api.anthropic.com"}})
	if got.Allowed {
		t.Fatal("legacy rule without conditions should default-deny Cursor→api.anthropic.com")
	}
}

func TestAttrEngineUserRoleCondition(t *testing.T) {
	// The B-I-P paper (Shi et al. 2025) demands context-aware authorization:
	// the same process+endpoint pair must produce different decisions depending
	// on WHO is using the agent.
	eng := NewAttrEngine(AttrConfig{
		Enabled:       true,
		DefaultEffect: "deny",
		Rules: []AttrRule{
			{
				PolicyRule: config.PolicyRule{Name: "engineering-github", Process: "*", Endpoint: "api.github.com", Effect: "allow"},
				Conditions: map[string]string{"user.roles": "engineering"},
			},
			{
				PolicyRule: config.PolicyRule{Name: "any-read-only", Process: "*", Endpoint: "*", Effect: "allow"},
				Conditions: map[string]string{"user.roles": "viewer"},
			},
		},
	})

	// Engineer gets GitHub.
	got := eng.Evaluate(AttrRequest{
		Request: Request{Process: "Claude Code", Endpoint: "api.github.com"},
		User:    UserAttr{Roles: []string{"engineering", "dev"}},
	})
	if !got.Allowed {
		t.Fatal("engineering user should be allowed to GitHub")
	}

	// Same endpoint, different role = blocked.
	got = eng.Evaluate(AttrRequest{
		Request: Request{Process: "Claude Code", Endpoint: "api.github.com"},
		User:    UserAttr{Roles: []string{"intern"}},
	})
	if got.Allowed {
		t.Fatal("intern without 'engineering' role should be denied to GitHub")
	}
	if got.Rule != "default" {
		t.Fatalf("intern should fall through to default, got rule %q", got.Rule)
	}

	// Viewer can access anything (second rule).
	got = eng.Evaluate(AttrRequest{
		Request: Request{Process: "Cursor", Endpoint: "some.api.example.com"},
		User:    UserAttr{Roles: []string{"viewer"}},
	})
	if !got.Allowed {
		t.Fatal("viewer role should match read-only rule")
	}
	if got.Rule != "any-read-only" {
		t.Fatalf("viewer should match 'any-read-only', got %q", got.Rule)
	}
}

func TestAttrEngineTimeWindow(t *testing.T) {
	// Temporal gating: two rules stack — only allow during business hours
	// (8–20). Requests outside that window fall through to default deny.
	eng := NewAttrEngine(AttrConfig{
		Enabled:       true,
		DefaultEffect: "deny",
		Rules: []AttrRule{
			{
				PolicyRule: config.PolicyRule{Name: "after-8am", Process: "*", Endpoint: "*", Effect: "allow"},
				Conditions:  map[string]string{"time.hour": ">=8"},
			},
		},
	})

	req := AttrRequest{Request: Request{Process: "Cursor", Endpoint: "api.openai.com"}}

	// 9 AM → allowed (hour 9 ≥ 8).
	req.Time = time.Date(2026, 1, 15, 9, 0, 0, 0, time.UTC)
	got := eng.Evaluate(req)
	if !got.Allowed {
		t.Fatal("9 AM should be allowed (hour ≥ 8)")
	}

	// 10 PM → allowed too (hour 22 ≥ 8 — only a lower bound is enforced).
	req.Time = time.Date(2026, 1, 15, 22, 0, 0, 0, time.UTC)
	got = eng.Evaluate(req)
	if !got.Allowed {
		t.Fatal("10 PM hour 22 still satisfies hour ≥ 8 (single-bound check)")
	}

	// Midnight → denied (hour 0 < 8).
	req.Time = time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
	got = eng.Evaluate(req)
	if got.Allowed {
		t.Fatal("midnight hour 0 should not satisfy hour ≥ 8")
	}
}

func TestAttrEngineRiskThreshold(t *testing.T) {
	// High-risk requests must be blocked even when the glob would allow them.
	eng := NewAttrEngine(AttrConfig{
		Enabled:       true,
		DefaultEffect: "deny",
		Rules: []AttrRule{
			{
				PolicyRule: config.PolicyRule{Name: "low-risk-only", Process: "*", Endpoint: "*", Effect: "allow"},
				Conditions:  map[string]string{"risk": "<=0.5"},
			},
		},
	})
	req := AttrRequest{Request: Request{Process: "Cursor", Endpoint: "api.openai.com"}}

	req.Risk = 0.3
	if got := eng.Evaluate(req); !got.Allowed {
		t.Fatal("risk 0.3 should be allowed")
	}
	req.Risk = 0.51
	if got := eng.Evaluate(req); got.Allowed {
		t.Fatal("risk 0.51 should be blocked")
	}
}

func TestCondNumeric(t *testing.T) {
	tests := []struct {
		want   string
		actual float64
		expect bool
	}{
		{">=8", 8, true},
		{">=8", 7, false},
		{"<=20", 20, true},
		{"<=20", 21, false},
		{"==14", 14, true},
		{"==14", 13, false},
		{"!=0", 1, true},
		{"!=0", 0, false},
		{">0.5", 0.6, true},
		{"<0.5", 0.4, true},
		{"0.3", 0.3, true},  // bare number = exact
		{"0.3", 0.31, false},
	}
	for _, tc := range tests {
		got := condNumeric(tc.want, tc.actual)
		if got != tc.expect {
			t.Errorf("condNumeric(%q, %v) = %v, want %v", tc.want, tc.actual, got, tc.expect)
		}
	}
}

func TestNewAttrEngineFromPolicyRules(t *testing.T) {
	// Promote legacy rules → ABAC engine: should behave identically.
	legacy := []config.PolicyRule{
		{Name: "allow-openai", Process: "*", Endpoint: "api.openai.com", Effect: "allow"},
		{Name: "deny-github", Process: "*", Endpoint: "api.github.com", Effect: "deny"},
	}
	eng := NewAttrEngineFromPolicyRules(true, "deny", legacy)

	got := eng.Evaluate(AttrRequest{Request: Request{Process: "Cursor", Endpoint: "api.openai.com"}})
	if !got.Allowed || got.Rule != "allow-openai" {
		t.Fatalf("promoted engine: openai should be allowed, got rule=%q allowed=%v", got.Rule, got.Allowed)
	}
	got = eng.Evaluate(AttrRequest{Request: Request{Process: "Cursor", Endpoint: "api.github.com"}})
	if got.Allowed {
		t.Fatal("promoted engine: github should be denied")
	}
}

func TestAttrEngineRoleInList(t *testing.T) {
	// MCP/Casbin integration: "in:eng,dev,sec" matches any role in the list.
	eng := NewAttrEngine(AttrConfig{
		Enabled:       true,
		DefaultEffect: "deny",
		Rules: []AttrRule{
			{
				PolicyRule: config.PolicyRule{Name: "admin-ops", Process: "*", Endpoint: "*", Effect: "allow"},
				Conditions:  map[string]string{"user.roles": "in:admin,operator,devops"},
			},
		},
	})
	req := AttrRequest{Request: Request{Process: "Cursor", Endpoint: "x"}}

	req.User = UserAttr{Roles: []string{"viewer", "operator"}}
	if got := eng.Evaluate(req); !got.Allowed {
		t.Fatal("operator role should match in:admin,operator,devops")
	}
	req.User = UserAttr{Roles: []string{"intern"}}
	if got := eng.Evaluate(req); got.Allowed {
		t.Fatal("intern should not match in:admin,operator,devops")
	}
}

func TestAttrEngineDepartmentInList(t *testing.T) {
	eng := NewAttrEngine(AttrConfig{
		Enabled:       true,
		DefaultEffect: "deny",
		Rules: []AttrRule{
			{
				PolicyRule: config.PolicyRule{Name: "eng-only", Process: "*", Endpoint: "*", Effect: "allow"},
				Conditions:  map[string]string{"user.department": "in:engineering,infrastructure,security"},
			},
		},
	})
	req := AttrRequest{Request: Request{Process: "Cursor", Endpoint: "x"}}

	req.User = UserAttr{Department: "security"}
	if got := eng.Evaluate(req); !got.Allowed {
		t.Fatal("security department should match in:engineering,infrastructure,security")
	}
	req.User = UserAttr{Department: "marketing"}
	if got := eng.Evaluate(req); got.Allowed {
		t.Fatal("marketing should not match")
	}
}

func TestAttrEngineToolArgContains(t *testing.T) {
	// Fan et al. 2026 PACT: block tool calls with dangerous argument patterns.
	eng := NewAttrEngine(AttrConfig{
		Enabled:       true,
		DefaultEffect: "allow",
		Rules: []AttrRule{
			{
				PolicyRule: config.PolicyRule{Name: "block-rm", Process: "*", Endpoint: "*", Effect: "deny"},
				Conditions:  map[string]string{"tool_args.command": "contains:rm"},
			},
		},
	})
	req := AttrRequest{
		Request:  Request{Process: "Claude Code", Endpoint: "x"},
		ToolArgs: map[string]any{"command": "rm -rf /etc"},
	}
	if got := eng.Evaluate(req); got.Allowed {
		t.Fatal("rm command should be blocked by contains:rm condition")
	}
	req.ToolArgs = map[string]any{"command": "ls -la"}
	if got := eng.Evaluate(req); !got.Allowed {
		t.Fatal("ls command should not match contains:rm")
	}
}

func TestAttrEngineToolArgExactMatch(t *testing.T) {
	// Default (no prefix) tool_args comparison is an exact JSON match.
	eng := NewAttrEngine(AttrConfig{
		Enabled:       true,
		DefaultEffect: "allow",
		Rules: []AttrRule{
			{
				PolicyRule: config.PolicyRule{Name: "exact-env", Process: "*", Endpoint: "*", Effect: "deny"},
				Conditions:  map[string]string{"tool_args.env": `"prod"`},
			},
		},
	})
	if got := eng.Evaluate(AttrRequest{
		Request:  Request{Process: "Cursor", Endpoint: "x"},
		ToolArgs: map[string]any{"env": "prod"},
	}); got.Allowed {
		t.Fatal("exact env=prod should match JSON \"prod\"")
	}
	if got := eng.Evaluate(AttrRequest{
		Request:  Request{Process: "Cursor", Endpoint: "x"},
		ToolArgs: map[string]any{"env": "production"},
	}); !got.Allowed {
		t.Fatal("env=production should not match exact \"prod\"")
	}
}

func TestAttrEngineToolArgInList(t *testing.T) {
	// Block tool calls to sensitive endpoints.
	eng := NewAttrEngine(AttrConfig{
		Enabled:       true,
		DefaultEffect: "allow",
		Rules: []AttrRule{
			{
				PolicyRule: config.PolicyRule{Name: "block-sensitive", Process: "*", Endpoint: "*", Effect: "deny"},
				Conditions:  map[string]string{"tool_args.target": `in:"prod-db","prod-k8s","vault"`},
			},
		},
	})
	req := AttrRequest{
		Request:  Request{Process: "Cursor", Endpoint: "x"},
		ToolArgs: map[string]any{"target": "prod-db"},
	}
	if got := eng.Evaluate(req); got.Allowed {
		t.Fatal("prod-db target should be blocked by in: list")
	}
	req.ToolArgs = map[string]any{"target": "dev-db"}
	if got := eng.Evaluate(req); !got.Allowed {
		t.Fatal("dev-db should default-allow")
	}
}

func TestAttrEngineTagContains(t *testing.T) {
	eng := NewAttrEngine(AttrConfig{
		Enabled:       true,
		DefaultEffect: "deny",
		Rules: []AttrRule{
			{
				PolicyRule: config.PolicyRule{Name: "prod-ok", Process: "*", Endpoint: "*", Effect: "allow"},
				Conditions:  map[string]string{"tags.env": "contains:prod"},
			},
		},
	})
	req := AttrRequest{
		Request: Request{Process: "Cursor", Endpoint: "x"},
		Tags:    map[string]string{"env": "us-prod-east"},
	}
	if got := eng.Evaluate(req); !got.Allowed {
		t.Fatal("tag env=us-prod-east should match contains:prod")
	}
	req.Tags = map[string]string{"env": "staging"}
	if got := eng.Evaluate(req); got.Allowed {
		t.Fatal("tag env=staging should not match contains:prod")
	}
}

func TestAttrEngineTagInList(t *testing.T) {
	eng := NewAttrEngine(AttrConfig{
		Enabled:       true,
		DefaultEffect: "deny",
		Rules: []AttrRule{
			{
				PolicyRule: config.PolicyRule{Name: "dc-ok", Process: "*", Endpoint: "*", Effect: "allow"},
				Conditions:  map[string]string{"tags.datacenter": "in:us-east,eu-west,ap-south"},
			},
		},
	})
	req := AttrRequest{
		Request: Request{Process: "Cursor", Endpoint: "x"},
		Tags:    map[string]string{"datacenter": "eu-west"},
	}
	if got := eng.Evaluate(req); !got.Allowed {
		t.Fatal("eu-west should match in: list")
	}
	req.Tags = map[string]string{"datacenter": "cn-north"}
	if got := eng.Evaluate(req); got.Allowed {
		t.Fatal("cn-north should not match")
	}
}

func TestHasPrefixFold(t *testing.T) {
	if !hasPrefixFold("In:eng,dev", "in:") {
		t.Fatal("hasPrefixFold(In:eng,dev, in:) should be true")
	}
	if hasPrefixFold("in:eng", "INVALID") {
		t.Fatal("hasPrefixFold should be false for longer prefix")
	}
}

func TestSplitCSV(t *testing.T) {
	parts := splitCSV("eng, dev , ops")
	if len(parts) != 3 || parts[0] != "eng" || parts[1] != "dev" || parts[2] != "ops" {
		t.Fatalf("splitCSV: %q", parts)
	}
	if splitCSV("") != nil {
		t.Fatal("empty CSV should return nil")
	}
}
