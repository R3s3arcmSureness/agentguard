// Package audit records structured security events. Events are emitted as
// JSON lines (one object per line) to a file and/or stderr. The schema is
// OpenTelemetry-friendly: flat attributes with a stable event name so a
// downstream OTel collector / log pipeline can ingest it directly.
//
// Academic grounding: ARGUS (2026) demands causal provenance for agent tool
// calls — every action must be traceable back to the prompt that triggered it.
// PACT (2026) and Deng & Gui (2026) extend this with TraceID/ParentID chains.
// AgentGuard implements this via TraceID (shared across one user interaction),
// ParentID (causal link to the preceding event), and RequestID (external
// correlation from the LLM provider's X-Request-ID header).
package audit

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"agentguard/internal/config"
	"agentguard/internal/core"
)

// fallback counters ensure timestamp-based IDs remain unique even if multiple
// events are generated in the same nanosecond.
var eventCounter atomic.Uint64
var traceCounter atomic.Uint64

// Event is a single audit record.
type Event struct {
	Time     time.Time      `json:"time"`
	Event    string         `json:"event"` // e.g. "interaction.blocked"
	Severity core.Severity  `json:"severity"`

	// Causal provenance (ARGUS 2026, PACT 2026).
	ID        string `json:"id,omitempty"`         // unique event identifier
	TraceID   string `json:"trace_id,omitempty"`   // shared across one interaction session
	ParentID  string `json:"parent_id,omitempty"`  // ID of the causal parent event
	RequestID string `json:"request_id,omitempty"` // external X-Request-ID from the LLM provider

	Process  string         `json:"process,omitempty"`
	PID      int32          `json:"pid,omitempty"`
	Endpoint string         `json:"endpoint,omitempty"`
	Provider string         `json:"provider,omitempty"`
	Tool     string         `json:"tool,omitempty"`
	Action   core.Action    `json:"action,omitempty"`
	Reason   string         `json:"reason,omitempty"`
	Findings []core.Finding `json:"findings,omitempty"`
}

// NewEventID returns a 16-char hex random event identifier.
func NewEventID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand.Read never fails on modern kernels, but if it does,
		// fall back to a timestamp-based ID that still has the promised length.
		n := eventCounter.Add(1)
		return fmt.Sprintf("%016x", uint64(time.Now().UnixNano())+n)
	}
	return hex.EncodeToString(b[:])
}

// NewTraceID returns a 32-char hex random trace identifier. The 32-hex-char
// format is compatible with the W3C trace-id portion of the traceparent header
// (00-{32hex trace-id}-{16hex parent-id}-{trace-flags}), so downstream OTel
// collectors can directly correlate AgentGuard audit events with upstream
// application traces.
func NewTraceID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		high := uint64(time.Now().UnixNano())
		low := traceCounter.Add(1)
		return fmt.Sprintf("%016x%016x", high, low)
	}
	return hex.EncodeToString(b[:])
}

// ParseTraceParent extracts the trace-id and parent-span-id from a W3C
// traceparent header value (e.g. "00-{32hex}-{16hex}-01"). The trace flags
// are ignored. Returns empty strings if the header is absent or malformed.
func ParseTraceParent(header string) (traceID, parentID string) {
	if header == "" {
		return "", ""
	}
	parts := splitTraceParent(header)
	if len(parts) != 4 || parts[0] != "00" {
		return "", ""
	}
	// Validate hex lengths: trace-id = 32, parent-id = 16.
	if len(parts[1]) == 32 && len(parts[2]) == 16 {
		return parts[1], parts[2]
	}
	return "", ""
}

// splitTraceParent splits on '-' without importing strings, keeping the audit
// package dependency-free.
func splitTraceParent(s string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '-' {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

// Logger serializes events to its sinks in a goroutine-safe way.
type Logger struct {
	mu     sync.Mutex
	sinks  []io.Writer
	file   *os.File
	closed bool
}

// New builds a Logger from audit config. The caller must Close it.
func New(cfg config.AuditConfig) (*Logger, error) {
	l := &Logger{}
	if !cfg.Enabled {
		return l, nil
	}
	if cfg.File != "" {
		f, err := os.OpenFile(cfg.File, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, err
		}
		l.file = f
		l.sinks = append(l.sinks, f)
	}
	if cfg.Console || cfg.File == "" {
		l.sinks = append(l.sinks, os.Stderr)
	}
	return l, nil
}

// Emit writes one event to all sinks.
func (l *Logger) Emit(ev Event) {
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	if len(l.sinks) == 0 {
		return
	}
	line, err := json.Marshal(ev)
	if err != nil {
		log.Printf("agentguard: audit marshal event: %v", err)
		return
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	for _, w := range l.sinks {
		if _, err := w.Write(line); err != nil {
			log.Printf("agentguard: audit write: %v", err)
		}
	}
}

// Close releases the file sink if any. It is safe to call more than once
// and safe to call concurrently with Emit (the in-flight Emit will finish
// before the file is removed from the sink list).
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	if l.file != nil {
		for i, w := range l.sinks {
			if w == l.file {
				l.sinks = append(l.sinks[:i], l.sinks[i+1:]...)
				break
			}
		}
		f := l.file
		l.file = nil
		return f.Close()
	}
	return nil
}

// FromVerdict builds an Event from an interaction + its verdict. It
// generates a unique event ID and populates TraceID/ParentID/RequestID from
// the interaction metadata when available.
func FromVerdict(in *core.Interaction, v core.Verdict) Event {
	ev := Event{
		ID:      NewEventID(),
		Time:    in.Time,
		Endpoint: in.Endpoint,
		Provider: in.Provider,
		Tool:    in.Tool,
		Action:  v.Action,
		Reason:  v.Reason,
		Findings: v.Findings,
		Severity: core.SeverityInfo,
	}
	if in.Meta != nil {
		ev.TraceID = in.Meta["trace_id"]
		ev.ParentID = in.Meta["parent_id"]
		ev.RequestID = in.Meta["request_id"]
		// Fallback: if trace_id isn't set and traceparent is present, extract
		// the W3C trace context automatically.
		if ev.TraceID == "" && in.Meta["traceparent"] != "" {
			ev.TraceID, ev.ParentID = ParseTraceParent(in.Meta["traceparent"])
		}
	}
	switch v.Action {
	case core.ActionBlock:
		ev.Event = "interaction.blocked"
		ev.Severity = core.SeverityHigh
	case core.ActionRedact:
		ev.Event = "interaction.redacted"
		ev.Severity = core.SeverityMedium
	default:
		ev.Event = "interaction.allowed"
	}
	if in.Process != nil {
		ev.Process = in.Process.Label
		ev.PID = in.Process.PID
	}
	return ev
}
