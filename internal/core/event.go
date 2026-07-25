// Package core defines the shared data model that flows through the AgentGuard
// pipeline: process discovery -> proxy -> policy -> guardrails -> audit.
package core

import "time"

// Action is the terminal decision for an intercepted interaction.
type Action string

const (
	// ActionAllow lets the interaction proceed unchanged.
	ActionAllow Action = "allow"
	// ActionRedact lets it proceed but with sensitive spans masked.
	ActionRedact Action = "redact"
	// ActionBlock stops the interaction.
	ActionBlock Action = "block"
)

// Severity ranks a finding or event.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// ManagedProcess describes a discovered AI IDE / Agent process that AgentGuard
// considers in scope for runtime protection.
type ManagedProcess struct {
	PID      int32     `json:"pid"`
	Name     string    `json:"name"`
	Exe      string    `json:"exe"`
	Kind     string    `json:"kind"`     // e.g. "ide", "agent-runtime", "local-model"
	Label    string    `json:"label"`    // matched signature label, e.g. "Cursor"
	FirstSeen time.Time `json:"first_seen"`
}

// Interaction is a single intercepted request/response between a managed
// process and an LLM / tool endpoint.
type Interaction struct {
	ID        string            `json:"id"`
	Time      time.Time         `json:"time"`
	Process   *ManagedProcess   `json:"process,omitempty"`
	Direction string            `json:"direction"` // "request" | "response"
	Endpoint  string            `json:"endpoint"`  // host the traffic targets
	Provider  string            `json:"provider"`  // resolved LLM provider label
	Tool      string            `json:"tool,omitempty"`
	Body      []byte            `json:"-"`
	Meta      map[string]string `json:"meta,omitempty"`
}

// Finding is one detection produced by a guardrail scanner.
type Finding struct {
	Rule     string   `json:"rule"`
	Category string   `json:"category"` // "pii" | "secret" | "prompt-injection"
	Severity Severity `json:"severity"`
	Excerpt  string   `json:"excerpt"`
	Start    int      `json:"start"`
	End      int      `json:"end"`
}

// Verdict is the combined outcome of policy + guardrails for an interaction.
type Verdict struct {
	Action   Action    `json:"action"`
	Reason   string    `json:"reason"`
	Findings []Finding `json:"findings,omitempty"`
	// Redacted holds the sanitized body when Action == ActionRedact.
	Redacted []byte `json:"-"`
}
