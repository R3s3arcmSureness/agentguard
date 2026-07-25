package audit

import (
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"agentguard/internal/core"
)

func TestNewEventID(t *testing.T) {
	id1 := NewEventID()
	id2 := NewEventID()
	if id1 == id2 {
		t.Fatal("two event IDs should not collide")
	}
	if len(id1) != 16 {
		t.Fatalf("event ID length = %d, want 16", len(id1))
	}
	// Hex characters only.
	for _, c := range id1 {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			t.Fatalf("event ID contains non-hex character: %q", string(c))
		}
	}
}

func TestNewTraceID(t *testing.T) {
	id1 := NewTraceID()
	id2 := NewTraceID()
	if id1 == id2 {
		t.Fatal("two trace IDs should not collide")
	}
	if len(id1) != 32 {
		t.Fatalf("trace ID length = %d, want 32", len(id1))
	}
}

func TestFromVerdictProvenance(t *testing.T) {
	in := &core.Interaction{
		ID:        "interaction-1",
		Time:      time.Now(),
		Process:   &core.ManagedProcess{Label: "Cursor", PID: 1234},
		Direction: "request",
		Endpoint:  "api.openai.com",
		Provider:  "OpenAI",
		Tool:      "chat_completion",
		Meta: map[string]string{
			"trace_id":   "trace-from-upstream",
			"parent_id":  "parent-from-upstream",
			"request_id": "x-req-12345",
		},
	}
	v := core.Verdict{
		Action: core.ActionAllow,
		Reason: "rule: allow-all",
	}
	ev := FromVerdict(in, v)

	if ev.ID == "" {
		t.Fatal("event ID should be generated")
	}
	if ev.TraceID != "trace-from-upstream" {
		t.Fatalf("TraceID = %q, want trace-from-upstream", ev.TraceID)
	}
	if ev.ParentID != "parent-from-upstream" {
		t.Fatalf("ParentID = %q, want parent-from-upstream", ev.ParentID)
	}
	if ev.RequestID != "x-req-12345" {
		t.Fatalf("RequestID = %q, want x-req-12345", ev.RequestID)
	}
	if ev.Process != "Cursor" || ev.PID != 1234 {
		t.Fatalf("Process fields: label=%q pid=%d", ev.Process, ev.PID)
	}
	if ev.Event != "interaction.allowed" {
		t.Fatalf("Event = %q, want interaction.allowed", ev.Event)
	}
}

func TestFromVerdictNoMeta(t *testing.T) {
	in := &core.Interaction{
		ID:        "i2",
		Time:      time.Now(),
		Endpoint:  "api.anthropic.com",
		Provider:  "Anthropic",
		Direction: "response",
		Meta:      nil,
	}
	v := core.Verdict{Action: core.ActionBlock, Reason: "guardrail: prompt-injection"}
	ev := FromVerdict(in, v)

	if ev.ID == "" {
		t.Fatal("event ID should be generated even without metadata")
	}
	if ev.TraceID != "" {
		t.Fatalf("TraceID should be empty when Meta is nil, got %q", ev.TraceID)
	}
	if ev.Event != "interaction.blocked" {
		t.Fatalf("Event = %q, want interaction.blocked", ev.Event)
	}
	if ev.Severity != core.SeverityHigh {
		t.Fatalf("block severity = %s, want high", ev.Severity)
	}
}

func TestFromVerdictRedactSeverity(t *testing.T) {
	in := &core.Interaction{ID: "i3", Time: time.Now(), Endpoint: "x"}
	v := core.Verdict{Action: core.ActionRedact, Reason: "pii-detected"}
	ev := FromVerdict(in, v)

	if ev.Event != "interaction.redacted" {
		t.Fatalf("Event = %q, want interaction.redacted", ev.Event)
	}
	if ev.Severity != core.SeverityMedium {
		t.Fatalf("redact severity = %s, want medium", ev.Severity)
	}
}

func TestEmitSerializesCausalFields(t *testing.T) {
	// Emit an event with provenance fields and capture the JSON.
	var buf strings.Builder
	l := &Logger{sinks: []io.Writer{&writeToString{&buf}}}
	ev := Event{
		ID:        "evt-001",
		TraceID:   "trace-abc",
		ParentID:  "evt-000",
		RequestID: "x-req-42",
		Event:     "interaction.allowed",
		Severity:  core.SeverityInfo,
		Process:   "Cursor",
		Endpoint:  "api.openai.com",
	}
	l.Emit(ev)

	var decoded Event
	if err := json.Unmarshal([]byte(buf.String()), &decoded); err != nil {
		t.Fatalf("unmarshal emitted event: %v", err)
	}
	if decoded.ID != "evt-001" {
		t.Fatalf("ID = %q", decoded.ID)
	}
	if decoded.TraceID != "trace-abc" {
		t.Fatalf("TraceID = %q", decoded.TraceID)
	}
	if decoded.ParentID != "evt-000" {
		t.Fatalf("ParentID = %q", decoded.ParentID)
	}
	if decoded.RequestID != "x-req-42" {
		t.Fatalf("RequestID = %q", decoded.RequestID)
	}
}

// writeToString implements io.Writer by appending to a strings.Builder.
type writeToString struct{ b *strings.Builder }

func (w *writeToString) Write(p []byte) (int, error) { return w.b.Write(p) }

func TestParseTraceParent(t *testing.T) {
	traceID, parentID := ParseTraceParent("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
	if traceID != "0af7651916cd43dd8448eb211c80319c" {
		t.Fatalf("traceID = %q", traceID)
	}
	if parentID != "b7ad6b7169203331" {
		t.Fatalf("parentID = %q", parentID)
	}
}

func TestParseTraceParentInvalidCases(t *testing.T) {
	cases := []string{
		"",
		"not-a-traceparent",
		"00-short-short-01",
		"ff-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01", // wrong version
		"00-0af7651916cd43dd8448eb211c80319c-tooshort-01",           // parent too long
	}
	for _, h := range cases {
		traceID, parentID := ParseTraceParent(h)
		if traceID != "" || parentID != "" {
			t.Errorf("ParseTraceParent(%q) = (%q, %q), want empty", h, traceID, parentID)
		}
	}
}

func TestFromVerdictExtractsTraceParent(t *testing.T) {
	// When Meta only has traceparent (no trace_id/parent_id), FromVerdict
	// should auto-extract from the W3C header.
	in := &core.Interaction{
		ID:        "i",
		Time:      time.Now(),
		Endpoint:  "api.openai.com",
		Provider:  "OpenAI",
		Direction: "request",
		Meta: map[string]string{
			"traceparent": "00-aaaabbbbccccddddeeeeffff00001111-2222333344445555-01",
		},
	}
	ev := FromVerdict(in, core.Verdict{Action: core.ActionAllow, Reason: "test"})
	if ev.TraceID != "aaaabbbbccccddddeeeeffff00001111" {
		t.Fatalf("TraceID from traceparent = %q", ev.TraceID)
	}
	if ev.ParentID != "2222333344445555" {
		t.Fatalf("ParentID from traceparent = %q", ev.ParentID)
	}
}

func TestFromVerdictPreferExplicitTraceID(t *testing.T) {
	// When both trace_id and traceparent are set, explicit trace_id wins.
	in := &core.Interaction{
		ID:        "i",
		Time:      time.Now(),
		Endpoint:  "x",
		Provider:  "x",
		Direction: "request",
		Meta: map[string]string{
			"trace_id":    "explicit-trace",
			"parent_id":   "explicit-parent",
			"traceparent": "00-ignored11111111111111111111111111-ignored2222222222-01",
		},
	}
	ev := FromVerdict(in, core.Verdict{Action: core.ActionAllow, Reason: "t"})
	if ev.TraceID != "explicit-trace" {
		t.Fatalf("expected explicit trace_id, got %q", ev.TraceID)
	}
	if ev.ParentID != "explicit-parent" {
		t.Fatalf("expected explicit parent_id, got %q", ev.ParentID)
	}
}

func TestEventIDIsW3CSpanIDCompatible(t *testing.T) {
	// EventID (16 hex chars) is compatible with W3C span-id format.
	id := NewEventID()
	if len(id) != 16 {
		t.Fatalf("event ID length = %d, want 16 (W3C span-id compatible)", len(id))
	}
}

func TestTraceIDIsW3CTraceIDCompatible(t *testing.T) {
	// TraceID (32 hex chars) is compatible with W3C trace-id format.
	id := NewTraceID()
	if len(id) != 32 {
		t.Fatalf("trace ID length = %d, want 32 (W3C trace-id compatible)", len(id))
	}
}

func TestLoggerCloseIsIdempotentAndSafe(t *testing.T) {
	l := &Logger{}
	if err := l.Close(); err != nil {
		t.Fatalf("first close should succeed: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("second close should be a no-op: %v", err)
	}

	// Closing while Emit is running must not panic or write to a closed file.
	var buf strings.Builder
	l = &Logger{sinks: []io.Writer{&writeToString{&buf}}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			l.Emit(Event{Event: "x"})
		}
	}()
	_ = l.Close()
	<-done
}
