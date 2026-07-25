package mgmt

import (
	"path/filepath"
	"testing"
	"time"
)

func TestStoreAdminSessionLifecycle(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	admin, err := store.UpsertAdmin("feishu", "u-123", "Alice", "alice@example.com")
	if err != nil {
		t.Fatalf("UpsertAdmin: %v", err)
	}
	if admin.ID != "feishu:u-123" {
		t.Fatalf("admin ID = %q, want feishu:u-123", admin.ID)
	}

	// Upserting the same identity must not create a second admin row and should
	// refresh the profile fields.
	if _, err := store.UpsertAdmin("feishu", "u-123", "Alice B", "aliceb@example.com"); err != nil {
		t.Fatalf("re-UpsertAdmin: %v", err)
	}

	sid, err := store.CreateSession(admin.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	got, ok, err := store.LookupSession(sid)
	if err != nil || !ok {
		t.Fatalf("LookupSession valid: ok=%v err=%v", ok, err)
	}
	if got.Name != "Alice B" || got.Email != "aliceb@example.com" {
		t.Fatalf("profile not refreshed on upsert: %+v", got)
	}

	// Unknown token resolves to not-found without error.
	if _, ok, err := store.LookupSession("deadbeef"); ok || err != nil {
		t.Fatalf("LookupSession unknown: ok=%v err=%v", ok, err)
	}

	// Logout invalidates the session.
	if err := store.DeleteSession(sid); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if _, ok, _ := store.LookupSession(sid); ok {
		t.Fatalf("session still valid after delete")
	}
}

func TestPasswordHashRoundTrip(t *testing.T) {
	encoded, err := hashPassword("hunter2")
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	if !verifyPassword(encoded, "hunter2") {
		t.Fatal("verifyPassword should accept correct password")
	}
	if verifyPassword(encoded, "wrong") {
		t.Fatal("verifyPassword should reject wrong password")
	}
}

func TestStoreSessionExpiryAndPurge(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	admin, err := store.UpsertAdmin("dingtalk", "d-9", "Bob", "")
	if err != nil {
		t.Fatalf("UpsertAdmin: %v", err)
	}
	// A session that expired one hour ago must not resolve and must be purged.
	sid, err := store.CreateSession(admin.ID, -time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, ok, _ := store.LookupSession(sid); ok {
		t.Fatalf("expired session resolved")
	}
	n, err := store.PurgeExpiredSessions()
	if err != nil {
		t.Fatalf("PurgeExpiredSessions: %v", err)
	}
	if n != 1 {
		t.Fatalf("purged %d sessions, want 1", n)
	}
}
