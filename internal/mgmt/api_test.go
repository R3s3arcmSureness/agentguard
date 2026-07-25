package mgmt

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"agentguard/internal/config"
)

// apiFixture builds a server (with enrollment enabled) and a test HTTP server,
// returning the base URL and store for assertions. Unlike consoleFixture it
// injects no admin session: the client control API is token-authenticated.
func apiFixture(t *testing.T, enrollToken string) (string, *Store) {
	t.Helper()
	dir := t.TempDir()
	srv, err := New(config.ServerConfig{
		Enabled:     true,
		ListenAddr:  "127.0.0.1:0",
		EnrollToken: enrollToken,
	}, dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { srv.Store().Close() })
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts.URL, srv.Store()
}

// TestEnrollClampsFields verifies untrusted client-reported metadata is trimmed
// and length-capped before it is persisted, so a hostile client cannot store an
// oversized hostname/platform/version.
func TestEnrollClampsFields(t *testing.T) {
	base, store := apiFixture(t, "secret-token")

	huge := strings.Repeat("x", maxFieldLen+500)
	body, _ := json.Marshal(enrollRequest{
		EnrollToken: "secret-token",
		Hostname:    "  host-a  ",
		Platform:    "windows/amd64",
		Version:     huge,
	})
	resp, err := http.Post(base+"/api/v1/enroll", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("POST enroll: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enroll status = %d, want 200", resp.StatusCode)
	}

	clients, err := store.ListClients()
	if err != nil || len(clients) != 1 {
		t.Fatalf("ListClients: n=%d err=%v", len(clients), err)
	}
	c := clients[0]
	if c.Hostname != "host-a" {
		t.Fatalf("hostname = %q, want trimmed %q", c.Hostname, "host-a")
	}
	if len(c.Version) != maxFieldLen {
		t.Fatalf("version len = %d, want capped at %d", len(c.Version), maxFieldLen)
	}
}

// TestEnrollRejectsBadToken confirms a wrong enroll token is refused with 401
// and enrolls nothing.
func TestEnrollRejectsBadToken(t *testing.T) {
	base, store := apiFixture(t, "secret-token")

	body, _ := json.Marshal(enrollRequest{EnrollToken: "wrong", Hostname: "h"})
	resp, err := http.Post(base+"/api/v1/enroll", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("POST enroll: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad-token enroll status = %d, want 401", resp.StatusCode)
	}
	if clients, err := store.ListClients(); err != nil || len(clients) != 0 {
		t.Fatalf("expected no clients, got n=%d err=%v", len(clients), err)
	}
}

// TestDecodeJSONRejectsTrailingData ensures a body carrying a second JSON value
// after the first is refused with 400 rather than silently ignored.
func TestDecodeJSONRejectsTrailingData(t *testing.T) {
	base, store := apiFixture(t, "secret-token")

	trailing := `{"enroll_token":"secret-token","hostname":"h"}{"enroll_token":"secret-token"}`
	resp, err := http.Post(base+"/api/v1/enroll", "application/json", strings.NewReader(trailing))
	if err != nil {
		t.Fatalf("POST enroll: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("trailing-data enroll status = %d, want 400", resp.StatusCode)
	}
	if clients, err := store.ListClients(); err != nil || len(clients) != 0 {
		t.Fatalf("expected no clients after rejected body, got n=%d err=%v", len(clients), err)
	}
}
