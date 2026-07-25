package mgmt

import (
	"errors"
	"path/filepath"
	"testing"
)

func newPasswordStore(t *testing.T) *Store {
	t.Helper()
	store, err := OpenStore(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func TestHashPasswordRoundTrip(t *testing.T) {
	h, err := hashPassword("s3cret")
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	if !verifyPassword(h, "s3cret") {
		t.Fatal("verifyPassword rejected the correct password")
	}
	if verifyPassword(h, "wrong") {
		t.Fatal("verifyPassword accepted a wrong password")
	}
	// Each hash carries a fresh salt, so the same password hashes differently.
	h2, err := hashPassword("s3cret")
	if err != nil {
		t.Fatalf("hashPassword 2: %v", err)
	}
	if h == h2 {
		t.Fatal("two hashes of the same password are identical (salt not applied)")
	}
	// A malformed encoding must never validate.
	if verifyPassword("not-a-hash", "s3cret") {
		t.Fatal("verifyPassword accepted a malformed encoding")
	}
}

func TestSeedDefaultAdminIdempotent(t *testing.T) {
	store := newPasswordStore(t)

	created, err := store.SeedDefaultAdmin("admin", "admin")
	if err != nil {
		t.Fatalf("SeedDefaultAdmin: %v", err)
	}
	if !created {
		t.Fatal("first SeedDefaultAdmin should report created=true")
	}
	// A second seed is a no-op and must not overwrite the (possibly changed)
	// password.
	if err := store.ChangeLocalPassword("local:admin", "admin", "newpass"); err != nil {
		t.Fatalf("ChangeLocalPassword: %v", err)
	}
	created, err = store.SeedDefaultAdmin("admin", "admin")
	if err != nil {
		t.Fatalf("re-SeedDefaultAdmin: %v", err)
	}
	if created {
		t.Fatal("second SeedDefaultAdmin should report created=false")
	}
	// The changed password must still be in effect (seed did not reset it).
	if _, err := store.VerifyLocalAdmin("admin", "newpass"); err != nil {
		t.Fatalf("VerifyLocalAdmin after re-seed: %v", err)
	}
	if _, err := store.VerifyLocalAdmin("admin", "admin"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("re-seed wrongly reset password: err=%v", err)
	}
}

func TestVerifyLocalAdmin(t *testing.T) {
	store := newPasswordStore(t)
	if _, err := store.SeedDefaultAdmin("admin", "admin"); err != nil {
		t.Fatalf("SeedDefaultAdmin: %v", err)
	}

	admin, err := store.VerifyLocalAdmin("admin", "admin")
	if err != nil {
		t.Fatalf("VerifyLocalAdmin correct: %v", err)
	}
	if admin.ID != "local:admin" || admin.Provider != LocalProvider {
		t.Fatalf("unexpected admin: %+v", admin)
	}
	if admin.LastLogin == 0 {
		t.Fatal("VerifyLocalAdmin should record last login")
	}

	// Wrong password and unknown user both surface ErrWrongPassword so callers
	// cannot distinguish them.
	if _, err := store.VerifyLocalAdmin("admin", "nope"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("wrong password: err=%v, want ErrWrongPassword", err)
	}
	if _, err := store.VerifyLocalAdmin("ghost", "admin"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("unknown user: err=%v, want ErrWrongPassword", err)
	}
}

func TestChangeLocalPassword(t *testing.T) {
	store := newPasswordStore(t)
	if _, err := store.SeedDefaultAdmin("admin", "admin"); err != nil {
		t.Fatalf("SeedDefaultAdmin: %v", err)
	}

	// A wrong current password is rejected and leaves the old one working.
	if err := store.ChangeLocalPassword("local:admin", "bad", "next"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("change with wrong current: err=%v, want ErrWrongPassword", err)
	}
	if _, err := store.VerifyLocalAdmin("admin", "admin"); err != nil {
		t.Fatalf("old password stopped working after failed change: %v", err)
	}

	if err := store.ChangeLocalPassword("local:admin", "admin", "next"); err != nil {
		t.Fatalf("ChangeLocalPassword: %v", err)
	}
	if _, err := store.VerifyLocalAdmin("admin", "next"); err != nil {
		t.Fatalf("new password not accepted: %v", err)
	}
	if _, err := store.VerifyLocalAdmin("admin", "admin"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("old password still works after change: err=%v", err)
	}
}
