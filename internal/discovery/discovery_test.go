package discovery

import (
	"testing"
	"time"

	"agentguard/internal/core"
)

// seedRegistry builds a registry with a controlled managed set + process table
// so control/attribution logic can be tested without a live process list.
func seedRegistry() *Registry {
	r := NewRegistry(nil)
	// Managed IDE at pid 100; helper child pid 200 -> 100 is NOT itself managed.
	r.seen[100] = &core.ManagedProcess{PID: 100, Name: "cursor.exe", Kind: "ide", Label: "Cursor", FirstSeen: time.Now()}
	r.table[100] = procInfo{pid: 100, ppid: 1, name: "cursor.exe"}
	r.table[200] = procInfo{pid: 200, ppid: 100, name: "node.exe"}
	return r
}

func TestManagedByPIDDirectMatch(t *testing.T) {
	r := seedRegistry()
	if mp := r.ManagedByPID(100); mp == nil || mp.Label != "Cursor" {
		t.Fatalf("ManagedByPID(100) = %v, want Cursor", mp)
	}
}

func TestManagedByPIDDoesNotWalkAncestors(t *testing.T) {
	r := seedRegistry()
	// A helper child of a managed IDE is not itself a control target.
	if mp := r.ManagedByPID(200); mp != nil {
		t.Fatalf("ManagedByPID(200) = %v, want nil (must not walk ancestors)", mp)
	}
	if mp := r.ManagedByPID(999); mp != nil {
		t.Fatalf("ManagedByPID(999) = %v, want nil for unknown pid", mp)
	}
}

func TestResolveWalksAncestors(t *testing.T) {
	r := seedRegistry()
	// Attribution (Resolve) must map the helper child back to the managed IDE.
	if mp := r.Resolve(200); mp == nil || mp.PID != 100 {
		t.Fatalf("Resolve(200) = %v, want managed pid 100", mp)
	}
}

func TestClassifyMatchesSignature(t *testing.T) {
	r := NewRegistry(nil)
	if sig, ok := r.classify("Cursor.exe"); !ok || sig.Label != "Cursor" {
		t.Errorf("classify(Cursor.exe) = %v,%v want Cursor", sig, ok)
	}
	if _, ok := r.classify("explorer.exe"); ok {
		t.Errorf("classify(explorer.exe) should not match a managed signature")
	}
}

func TestCodexNotMisclassifiedAsVSCode(t *testing.T) {
	r := NewRegistry(nil)
	sig, matched := r.classify("codex.exe")
	if !matched {
		t.Fatal("codex.exe should be classified")
	}
	if sig.Label != "OpenAI Codex CLI" {
		t.Fatalf("codex.exe classified as %q, want OpenAI Codex CLI", sig.Label)
	}
}
