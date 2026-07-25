// Package policy implements a User->Agent->Tool authorization engine. Rules are
// evaluated top-to-bottom; the first matching rule decides. If none match, the
// configured default effect applies.
package policy

import (
	"strings"

	"agentguard/internal/config"
	"agentguard/internal/core"
)

// Engine evaluates policy rules against interactions.
type Engine struct {
	cfg config.PolicyConfig
}

// New builds a policy Engine.
func New(cfg config.PolicyConfig) *Engine {
	return &Engine{cfg: cfg}
}

// Request is the tuple evaluated against the rule set.
type Request struct {
	Process  string // managed process label or name
	Endpoint string // target host
	Tool     string // tool name (may be empty for plain LLM calls)
}

// Decision is the outcome of a policy evaluation.
type Decision struct {
	Allowed bool
	Rule    string // name of the matched rule, or "default"
}

// Evaluate returns the authorization decision for req.
func (e *Engine) Evaluate(req Request) Decision {
	if !e.cfg.Enabled {
		return Decision{Allowed: true, Rule: "policy-disabled"}
	}
	for _, r := range e.cfg.Rules {
		if globMatch(r.Process, req.Process) &&
			globMatch(r.Endpoint, req.Endpoint) &&
			globMatch(r.Tool, req.Tool) {
			return Decision{Allowed: strings.EqualFold(r.Effect, "allow"), Rule: r.Name}
		}
	}
	return Decision{Allowed: !strings.EqualFold(e.cfg.DefaultEffect, "deny"), Rule: "default"}
}

// ToVerdictAction maps a denied decision to a block action.
func (d Decision) ToVerdictAction() core.Action {
	if d.Allowed {
		return core.ActionAllow
	}
	return core.ActionBlock
}

// globMatch supports '*' as a wildcard matching any run of characters.
// An empty or "*" pattern matches everything. Matching is case-insensitive.
func globMatch(pattern, s string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	pattern = strings.ToLower(pattern)
	s = strings.ToLower(s)
	parts := strings.Split(pattern, "*")

	// No wildcard: exact match.
	if len(parts) == 1 {
		return pattern == s
	}
	// Anchor first segment.
	if parts[0] != "" {
		if !strings.HasPrefix(s, parts[0]) {
			return false
		}
		s = s[len(parts[0]):]
	}
	// Anchor last segment.
	last := parts[len(parts)-1]
	if last != "" {
		if !strings.HasSuffix(s, last) {
			return false
		}
		s = s[:len(s)-len(last)]
	}
	// Middle segments in order.
	for _, mid := range parts[1 : len(parts)-1] {
		if mid == "" {
			continue
		}
		idx := strings.Index(s, mid)
		if idx < 0 {
			return false
		}
		s = s[idx+len(mid):]
	}
	return true
}
