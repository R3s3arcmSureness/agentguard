// Package policy — attribute-based authorization engine.
//
// The academic consensus (Shi et al. 2025 "B-I-P framework", Fan et al. 2026
// "PACT", Dehghantanha 2026 SoK) is that static glob-based RBAC is insufficient
// for AI agents: an agent's trust state changes dynamically during a session,
// and authorization must account for context — who, when, how risky, and which
// arguments are in play.
//
// AttrEngine implements attribute-based access control (ABAC) on top of the
// existing glob-based rule engine. Rules can carry optional conditions that
// reference attributes from the request context (user identity, time window,
// risk score, tool arguments). Conditions are simple key-value comparisons in
// JSON form, evaluated without any third-party dependency.
package policy

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"agentguard/internal/config"
)

// AttrRequest is the extended evaluation context for ABAC. In addition to
// the static process/endpoint/tool triple, it carries dynamic attributes that
// capture the agent's belief→intention→permission state (B-I-P).
type AttrRequest struct {
	Request

	// User carries the authenticated identity, if known (from SSO or local
	// account). Empty for unauthenticated tool calls.
	User UserAttr `json:"user,omitempty"`

	// Time is the wall-clock moment of the request, so rules can restrict
	// operations to business hours, maintenance windows, etc.
	Time time.Time `json:"time,omitempty"`

	// Risk is a 0.0–1.0 score representing how suspicious this request is
	// (e.g. derived from prompt-injection detectors or anomaly scoring). Rules
	// can block above a threshold.
	Risk float64 `json:"risk,omitempty"`

	// ToolArgs mirrors the arguments the agent is about to pass to a tool, so
	// rules can do argument-level gating (Fan et al. 2026 PACT).
	ToolArgs map[string]any `json:"tool_args,omitempty"`

	// Tags is an open set of key-value labels the caller can attach, useful
	// for environment- or deployment-specific policies without schema changes.
	Tags map[string]string `json:"tags,omitempty"`
}

// UserAttr is the resolved identity of the human behind the agent.
type UserAttr struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Email      string   `json:"email"`
	Roles      []string `json:"roles,omitempty"`
	Department string   `json:"department,omitempty"`
}

// AttrRule extends the static glob rule with optional ABAC conditions. When
// conditions are present, they must ALL evaluate to true for the rule to fire;
// when absent the rule behaves as a plain glob rule (matching any context).
type AttrRule struct {
	config.PolicyRule
	// Conditions is a map of attribute paths → expected values. A path like
	// "user.roles" with value "*" matches any non-empty role list; "time.hour"
	// with value ">=8" restricts to hour ≥ 8; "risk" with value "<=0.5"
	// blocks high-risk requests. When nil or empty, the rule fires on glob
	// match alone (backward compatible).
	Conditions map[string]string `json:"conditions,omitempty"`
}

// AttrConfig is the ABAC-augmented policy configuration. It shares the same
// structure as the existing PolicyConfig but attaches optional conditions to
// each rule.
type AttrConfig struct {
	Enabled       bool       `json:"enabled"`
	DefaultEffect string     `json:"default_effect"` // "allow" | "deny"
	Rules         []AttrRule `json:"rules"`
}

// AttrEngine evaluates ABAC rules against a context-rich request.
type AttrEngine struct {
	cfg AttrConfig
}

// NewAttrEngine builds an ABAC engine from config (typically the server-side
// policy JSON). For backward compatibility, a list of plain PolicyRules is
// promoted to AttrRules with no conditions.
func NewAttrEngine(cfg AttrConfig) *AttrEngine {
	return &AttrEngine{cfg: cfg}
}

// NewAttrEngineFromPolicyRules promotes legacy PolicyRules to ABAC rules.
func NewAttrEngineFromPolicyRules(enabled bool, defaultEffect string, rules []config.PolicyRule) *AttrEngine {
	ar := make([]AttrRule, len(rules))
	for i, r := range rules {
		ar[i] = AttrRule{PolicyRule: r}
	}
	return &AttrEngine{cfg: AttrConfig{Enabled: enabled, DefaultEffect: defaultEffect, Rules: ar}}
}

// Evaluate returns the authorization decision for req. Conditions are evaluated
// lazily: only when a glob match is found do we check the ABAC conditions. If
// no rule matches, the default effect applies.
func (e *AttrEngine) Evaluate(req AttrRequest) Decision {
	if !e.cfg.Enabled {
		return Decision{Allowed: true, Rule: "policy-disabled"}
	}
	for _, r := range e.cfg.Rules {
		if !globMatch(r.Process, req.Process) ||
			!globMatch(r.Endpoint, req.Endpoint) ||
			!globMatch(r.Tool, req.Tool) {
			continue
		}
		// Glob match succeeded; now evaluate ABAC conditions.
		if !e.conditionsMatch(r.Conditions, req) {
			continue
		}
		return Decision{Allowed: strings.EqualFold(r.Effect, "allow"), Rule: r.Name}
	}
	return Decision{Allowed: !strings.EqualFold(e.cfg.DefaultEffect, "deny"), Rule: "default"}
}

// conditionsMatch returns true when every condition in conds is satisfied by
// the request context. An empty/nil conds map always matches (backward compat).
func (e *AttrEngine) conditionsMatch(conds map[string]string, req AttrRequest) bool {
	if len(conds) == 0 {
		return true
	}
	for path, want := range conds {
		if !condMatch(path, want, req) {
			return false
		}
	}
	return true
}

// condMatch evaluates a single condition expression. Supported paths:
//
//	user.roles          – value must appear in the user's role list
//	user.department     – exact string match
//	user.id             – exact string match
//	time.hour           – numeric comparison  (>=8, <=20, ==14)
//	time.weekday        – numeric comparison  (1=Mon..7=Sun) or name (Monday)
//	risk                – numeric comparison  (<=0.5, <0.7, ==0.0)
//	tool_args.<key>     – exact match against the value's JSON representation
//	tags.<key>          – exact string match
func condMatch(path, want string, req AttrRequest) bool {
	parts := strings.SplitN(path, ".", 2)
	if len(parts) == 0 {
		return false
	}
	switch parts[0] {
	case "user":
		return condUser(parts, want, req.User)
	case "time":
		return condTime(parts, want, req.Time)
	case "risk":
		return condNumeric(want, req.Risk)
	case "tool_args":
		return condToolArg(parts, want, req.ToolArgs)
	case "tags":
		return condTag(parts, want, req.Tags)
	}
	return false
}

// condUser evaluates a condition on the UserAttr.
func condUser(parts []string, want string, u UserAttr) bool {
	if len(parts) < 2 {
		return false
	}
	switch parts[1] {
	case "roles":
		// "in:eng,dev" — matches if user has any of the listed roles.
		if hasPrefixFold(want, "in:") {
			return roleInList(want[3:], u.Roles)
		}
		// "*" matches any non-empty role list.
		if want == "*" {
			return len(u.Roles) > 0
		}
		for _, r := range u.Roles {
			if strings.EqualFold(r, want) {
				return true
			}
		}
		return false
	case "department":
		if hasPrefixFold(want, "in:") {
			return stringInList(want[3:], u.Department)
		}
		return strings.EqualFold(u.Department, want)
	case "id":
		return u.ID == want
	case "email":
		return strings.EqualFold(u.Email, want)
	case "name":
		if hasPrefixFold(want, "contains:") {
			return containsFold(u.Name, want[9:])
		}
		return strings.EqualFold(u.Name, want)
	}
	return false
}

// hasPrefixFold reports whether s starts with prefix (case-insensitive).
func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// roleInList checks whether any role in roles matches one of the
// comma-separated entries in list.
func roleInList(list string, roles []string) bool {
	for _, entry := range splitCSV(list) {
		for _, r := range roles {
			if strings.EqualFold(r, entry) {
				return true
			}
		}
	}
	return false
}

// stringInList checks whether value appears (case-insensitive) in the
// comma-separated list.
func stringInList(list, value string) bool {
	for _, entry := range splitCSV(list) {
		if strings.EqualFold(value, entry) {
			return true
		}
	}
	return false
}

// containsFold reports whether s contains substr (case-insensitive).
func containsFold(s, substr string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(substr))
}

// splitCSV splits a comma-separated string, trimming whitespace from each
// entry. An empty string returns nil.
func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
	}
	return parts
}

// condTime evaluates a condition on the wall-clock time.
func condTime(parts []string, want string, t time.Time) bool {
	if t.IsZero() {
		return false
	}
	if len(parts) < 2 {
		return false
	}
	switch parts[1] {
	case "hour":
		return condNumeric(want, float64(t.Hour()))
	case "weekday":
		// Accept numeric (1=Monday) or English name with optional operator.
		if wd, err := strconv.Atoi(want); err == nil {
			return condNumeric(fmt.Sprintf("==%d", wd), float64(t.Weekday())+1)
		}
		// Check for operator-prefixed name: "!=Monday", "==Monday".
		for _, op := range []string{"==", "!="} {
			if strings.HasPrefix(want, op) {
				name := want[len(op):]
				match := strings.EqualFold(t.Weekday().String(), name)
				if op == "!=" {
					return !match
				}
				return match
			}
		}
		return strings.EqualFold(t.Weekday().String(), want)
	}
	return false
}

// condNumeric evaluates a comparison like ">=8", "<=0.5", "==14", "!=0".
// If want is a bare number (no operator), it is treated as "==".
// Equality comparisons use an epsilon tolerance (1e-9) to avoid IEEE 754
// false-negatives from floating-point rounding (e.g. 0.1+0.2 != 0.3).
func condNumeric(want string, actual float64) bool {
	want = strings.TrimSpace(want)
	if want == "" {
		return false
	}
	// Try operator-prefixed.
	for _, op := range []string{">=", "<=", "!=", "==", ">", "<"} {
		if strings.HasPrefix(want, op) {
			val, err := strconv.ParseFloat(strings.TrimSpace(want[len(op):]), 64)
			if err != nil {
				return false
			}
			switch op {
			case ">=":
				return actual >= val
			case "<=":
				return actual <= val
			case "!=":
				return math.Abs(actual-val) > 1e-9
			case "==":
				return math.Abs(actual-val) < 1e-9
			case ">":
				return actual > val
			case "<":
				return actual < val
			}
		}
	}
	// No operator: bare number = exact equality (epsilon tolerance).
	val, err := strconv.ParseFloat(want, 64)
	if err != nil {
		return false
	}
	return math.Abs(actual-val) < 1e-9
}

// condToolArg evaluates a condition on a specific tool argument by key. The
// value is compared by JSON-encoding the argument and doing a string match
// (case-insensitive for readability). Supports "in:a,b,c" (value matches any
// of the list) and "contains:substr" (value contains the substring). A "*"
// want matches any non-nil value.
func condToolArg(parts []string, want string, args map[string]any) bool {
	if len(parts) < 2 || args == nil {
		return false
	}
	key := parts[1]
	val, ok := args[key]
	if !ok {
		return false
	}
	if want == "*" {
		return val != nil
	}
	j, err := json.Marshal(val)
	if err != nil {
		return false // un-marshalable value → fail closed
	}
	js := string(j)
	if hasPrefixFold(want, "in:") {
		return stringInList(want[3:], js)
	}
	if hasPrefixFold(want, "contains:") {
		return containsFold(js, want[9:])
	}
	// Exact match against the JSON representation, as documented.
	return strings.EqualFold(js, want)
}

// condTag compares a tag value. Supports "in:a,b" (value in list),
// "contains:s" (substring match), and "*" (any non-empty value).
func condTag(parts []string, want string, tags map[string]string) bool {
	if len(parts) < 2 || tags == nil {
		return false
	}
	key := parts[1]
	val, ok := tags[key]
	if !ok {
		return false
	}
	if want == "*" {
		return val != ""
	}
	if hasPrefixFold(want, "in:") {
		return stringInList(want[3:], val)
	}
	if hasPrefixFold(want, "contains:") {
		return containsFold(val, want[9:])
	}
	return strings.EqualFold(val, want)
}
