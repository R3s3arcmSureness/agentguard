package control

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"agentguard/internal/config"
	"agentguard/internal/mgmt"
	"agentguard/internal/signing"
	"agentguard/internal/updater"
)

// newMgmtServer builds a management Server wired to a test HTTP server, so the
// control client exercises the real server handlers end-to-end. It returns the
// server, its store (for setup/assertions), and the base URL.
func newMgmtServer(t *testing.T, enrollToken, signingKeyB64 string) (*httptest.Server, *mgmt.Store) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.ServerConfig{
		Enabled:     true,
		ListenAddr:  "127.0.0.1:0",
		BaseURL:     "http://console.example",
		DBPath:      filepath.Join(dir, "server.db"),
		EnrollToken: enrollToken,
	}
	if signingKeyB64 != "" {
		keyPath := filepath.Join(dir, "signing.key")
		if err := os.WriteFile(keyPath, []byte(signingKeyB64), 0o600); err != nil {
			t.Fatalf("write signing key: %v", err)
		}
		cfg.SigningKey = keyPath
	}
	srv, err := mgmt.New(cfg, dir)
	if err != nil {
		t.Fatalf("mgmt.New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(func() { srv.Store().Close() })
	return ts, srv.Store()
}

func TestControlEnrollHeartbeatPull(t *testing.T) {
	pubB64, privB64, err := updater.GenerateKeypair()
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	ts, store := newMgmtServer(t, "secret-enroll", privB64)

	// Seed a policy and remember its config so we can compare after the pull.
	pushed := config.Default()
	pushed.ProxyAddr = "127.0.0.1:18080"
	cfgBytes, err := json.Marshal(pushed)
	if err != nil {
		t.Fatalf("marshal policy config: %v", err)
	}
	policyID, err := store.CreatePolicy("test-policy", string(cfgBytes))
	if err != nil {
		t.Fatalf("CreatePolicy: %v", err)
	}

	dataDir := t.TempDir()
	configPath := filepath.Join(dataDir, "client-config.json")
	c, err := New(config.ControlConfig{
		Enabled:     true,
		ServerURL:   ts.URL,
		EnrollToken: "secret-enroll",
		PublicKey:   pubB64,
		ConfigPath:  configPath,
	}, dataDir, "0.1.0", nil)
	if err != nil {
		t.Fatalf("control.New: %v", err)
	}

	ctx := context.Background()

	// 1) Enroll: the server should now know this client.
	if err := c.enroll(ctx); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if c.st.ClientID == "" || c.st.ClientToken == "" {
		t.Fatal("enroll did not populate client identity")
	}
	clients, err := store.ListClients()
	if err != nil || len(clients) != 1 {
		t.Fatalf("ListClients: n=%d err=%v", len(clients), err)
	}
	clientID := clients[0].ID

	// 2) Before assignment, heartbeat reports no config available.
	hb, err := c.heartbeat(ctx)
	if err != nil {
		t.Fatalf("heartbeat (pre-assign): %v", err)
	}
	if hb.ConfigAvailable {
		t.Fatal("config should not be available before policy assignment")
	}

	// 3) Assign the policy, then heartbeat should advertise version 1.
	if err := store.AssignPolicy(clientID, policyID); err != nil {
		t.Fatalf("AssignPolicy: %v", err)
	}
	hb, err = c.heartbeat(ctx)
	if err != nil {
		t.Fatalf("heartbeat (post-assign): %v", err)
	}
	if !hb.ConfigAvailable || hb.PolicyVersion != 1 {
		t.Fatalf("expected available v1, got avail=%v v=%d", hb.ConfigAvailable, hb.PolicyVersion)
	}

	// 4) Pull: the config file should be written and match what was pushed.
	if err := c.pullConfig(ctx); err != nil {
		t.Fatalf("pullConfig: %v", err)
	}
	got, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read pulled config: %v", err)
	}
	var gotCfg config.Config
	if err := json.Unmarshal(got, &gotCfg); err != nil {
		t.Fatalf("parse pulled config: %v", err)
	}
	if gotCfg.ProxyAddr != "127.0.0.1:18080" {
		t.Fatalf("pulled config proxy_addr = %q, want 127.0.0.1:18080", gotCfg.ProxyAddr)
	}
	if c.st.LastAppliedVersion != 1 {
		t.Fatalf("LastAppliedVersion = %d, want 1", c.st.LastAppliedVersion)
	}
}

func TestControlRejectsBadSignature(t *testing.T) {
	// Client trusts a DIFFERENT key than the server signs with.
	clientPub, _, _ := updater.GenerateKeypair()
	_, serverPriv, _ := updater.GenerateKeypair()
	ts, store := newMgmtServer(t, "secret-enroll", serverPriv)

	cfgBytes, _ := json.Marshal(config.Default())
	policyID, err := store.CreatePolicy("p", string(cfgBytes))
	if err != nil {
		t.Fatalf("CreatePolicy: %v", err)
	}

	dataDir := t.TempDir()
	c, err := New(config.ControlConfig{
		Enabled:     true,
		ServerURL:   ts.URL,
		EnrollToken: "secret-enroll",
		PublicKey:   clientPub,
		ConfigPath:  filepath.Join(dataDir, "cfg.json"),
	}, dataDir, "0.1.0", nil)
	if err != nil {
		t.Fatalf("control.New: %v", err)
	}
	ctx := context.Background()
	if err := c.enroll(ctx); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	clients, _ := store.ListClients()
	if err := store.AssignPolicy(clients[0].ID, policyID); err != nil {
		t.Fatalf("AssignPolicy: %v", err)
	}
	if err := c.pullConfig(ctx); err == nil {
		t.Fatal("expected signature verification to fail, got nil error")
	}
	if _, err := os.Stat(c.cfg.ConfigPath); !os.IsNotExist(err) {
		t.Fatal("config file must not be written when signature verification fails")
	}
}

func TestControlEnrollWrongToken(t *testing.T) {
	ts, _ := newMgmtServer(t, "correct-token", "")
	dataDir := t.TempDir()
	c, err := New(config.ControlConfig{
		Enabled:     true,
		ServerURL:   ts.URL,
		EnrollToken: "wrong-token",
		ConfigPath:  filepath.Join(dataDir, "cfg.json"),
	}, dataDir, "0.1.0", nil)
	if err != nil {
		t.Fatalf("control.New: %v", err)
	}
	if err := c.enroll(context.Background()); err == nil {
		t.Fatal("expected enroll with wrong token to fail")
	}
}

// TestControlStatePersistence verifies a client reloads its identity rather than
// re-enrolling after a restart.
func TestControlStatePersistence(t *testing.T) {
	ts, _ := newMgmtServer(t, "secret", "")
	dataDir := t.TempDir()
	cc := config.ControlConfig{
		Enabled:     true,
		ServerURL:   ts.URL,
		EnrollToken: "secret",
		ConfigPath:  filepath.Join(dataDir, "cfg.json"),
	}
	c1, err := New(cc, dataDir, "0.1.0", nil)
	if err != nil {
		t.Fatalf("control.New: %v", err)
	}
	if err := c1.enroll(context.Background()); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	id1 := c1.st.ClientID

	c2, err := New(cc, dataDir, "0.1.0", nil)
	if err != nil {
		t.Fatalf("control.New (reload): %v", err)
	}
	if c2.st.ClientID != id1 {
		t.Fatalf("reloaded client id = %q, want %q", c2.st.ClientID, id1)
	}
}

// TestControlReenrollsAfterIdentityRejected verifies the client self-heals when
// the server no longer recognizes its identity (e.g. a DB reset or a rotated
// token): a heartbeat 401 must drop the stale id/token and re-enroll, yielding a
// fresh identity the server accepts — instead of failing every cycle forever.
func TestControlReenrollsAfterIdentityRejected(t *testing.T) {
	ts, store := newMgmtServer(t, "secret", "")
	dataDir := t.TempDir()
	c, err := New(config.ControlConfig{
		Enabled:     true,
		ServerURL:   ts.URL,
		EnrollToken: "secret",
		ConfigPath:  filepath.Join(dataDir, "cfg.json"),
	}, dataDir, "0.1.0", nil)
	if err != nil {
		t.Fatalf("control.New: %v", err)
	}
	ctx := context.Background()
	if err := c.enroll(ctx); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	oldID := c.st.ClientID

	// Simulate the server rejecting our identity: corrupt the stored token so
	// VerifyClient fails and heartbeat returns 401.
	c.st.ClientToken = "no-longer-valid"
	c.st.LastAppliedVersion = 7
	if err := c.saveState(); err != nil {
		t.Fatalf("saveState: %v", err)
	}

	// One cycle should detect the 401, reset, and re-enroll.
	c.cycle(ctx)

	if c.st.ClientID == "" {
		t.Fatal("client did not re-enroll after identity rejection")
	}
	if c.st.ClientID == oldID {
		t.Fatalf("re-enroll reused the rejected id %q", oldID)
	}
	if c.st.LastAppliedVersion != 0 {
		t.Fatalf("LastAppliedVersion = %d after re-enroll, want reset to 0", c.st.LastAppliedVersion)
	}
	// The new identity must be one the server actually accepts.
	if _, err := c.heartbeat(ctx); err != nil {
		t.Fatalf("heartbeat after re-enroll failed: %v", err)
	}
	// The server should now hold two clients: the orphaned old one and the new.
	clients, err := store.ListClients()
	if err != nil {
		t.Fatalf("ListClients: %v", err)
	}
	var foundNew bool
	for _, cl := range clients {
		if cl.ID == c.st.ClientID {
			foundNew = true
		}
	}
	if !foundNew {
		t.Fatal("re-enrolled client id not found in server store")
	}
}

// TestControlStateIntegrity verifies that the HMAC signature protects
// control.json from offline tampering: a valid round-trip loads successfully,
// a tampered file is rejected, and a file without a sig (backward compat) is
// accepted.
func TestControlStateIntegrity(t *testing.T) {
	dataDir := t.TempDir()
	cc := config.ControlConfig{
		Enabled:     true,
		ServerURL:   "http://unused",
		EnrollToken: "enroll-key",
		ConfigPath:  filepath.Join(dataDir, "cfg.json"),
	}
	c, err := New(cc, dataDir, "0.1.0", nil)
	if err != nil {
		t.Fatalf("control.New: %v", err)
	}

	// Simulate enrollment: set identity and save (should write sig).
	c.st.ClientID = "client-abc"
	c.st.ClientToken = "tok-xyz"
	c.st.LastAppliedVersion = 3
	if err := c.saveState(); err != nil {
		t.Fatalf("saveState: %v", err)
	}

	// Verify sig file exists.
	if _, err := os.Stat(c.sigPath()); os.IsNotExist(err) {
		t.Fatal("sig file not created after saveState with token")
	}

	// Reload should succeed — identity preserved.
	c2, err := New(cc, dataDir, "0.1.0", nil)
	if err != nil {
		t.Fatalf("control.New (reload): %v", err)
	}
	if c2.st.ClientID != "client-abc" || c2.st.ClientToken != "tok-xyz" || c2.st.LastAppliedVersion != 3 {
		t.Fatalf("reloaded identity mismatch: got %+v", c2.st)
	}

	// Tamper with the state file — sig should no longer match.
	data, _ := os.ReadFile(c.statePath)
	tampered := make([]byte, len(data))
	copy(tampered, data)
	if len(tampered) > 0 {
		tampered[len(tampered)-1] ^= 0xFF // flip last byte
	}
	if err := os.WriteFile(c.statePath, tampered, 0o600); err != nil {
		t.Fatalf("write tampered state: %v", err)
	}
	if _, err := New(cc, dataDir, "0.1.0", nil); err == nil {
		t.Fatal("expected loadState to fail on tampered state file")
	}

	// Restore valid state, delete the sig file (backward compat).
	os.WriteFile(c.statePath, data, 0o600)
	os.Remove(c.sigPath())
	c3, err := New(cc, dataDir, "0.1.0", nil)
	if err != nil {
		t.Fatalf("loadState should accept state without sig (backward compat): %v", err)
	}
	if c3.st.ClientID != "client-abc" {
		t.Fatalf("backward-compat load got id=%q", c3.st.ClientID)
	}
	// After loading without sig, the sig file should be regenerated.
	if _, err := os.Stat(c3.sigPath()); os.IsNotExist(err) {
		t.Fatal("sig file was not regenerated after backward-compat load")
	}
}

// TestControlStateIntegrityNoKey verifies that when no key material is
// available (no token, no enroll token), saveState does not write a sig file
// and loadState does not expect one.
func TestControlStateIntegrityNoKey(t *testing.T) {
	dataDir := t.TempDir()
	cc := config.ControlConfig{
		Enabled:    true,
		ServerURL:  "http://unused",
		ConfigPath: filepath.Join(dataDir, "cfg.json"),
		// No EnrollToken.
	}
	c, err := New(cc, dataDir, "0.1.0", nil)
	if err != nil {
		t.Fatalf("control.New: %v", err)
	}
	c.st.ClientID = "no-key-client"
	if err := c.saveState(); err != nil {
		t.Fatalf("saveState without key: %v", err)
	}
	// No sig file expected because there's no signing key.
	if _, err := os.Stat(c.sigPath()); !os.IsNotExist(err) {
		t.Fatal("sig file should not exist when no key material is available")
	}
	// Reload should still work fine.
	c2, err := New(cc, dataDir, "0.1.0", nil)
	if err != nil {
		t.Fatalf("reload without sig: %v", err)
	}
	if c2.st.ClientID != "no-key-client" {
		t.Fatalf("reload id=%q", c2.st.ClientID)
	}
}

// TestControlResetIdentityClearsSig verifies that after resetIdentity the
// signature file matches the emptied state rather than the old identity.
func TestControlResetIdentityClearsSig(t *testing.T) {
	dataDir := t.TempDir()
	cc := config.ControlConfig{
		Enabled:     true,
		ServerURL:   "http://unused",
		EnrollToken: "ek",
		ConfigPath:  filepath.Join(dataDir, "cfg.json"),
	}
	c, err := New(cc, dataDir, "0.1.0", nil)
	if err != nil {
		t.Fatalf("control.New: %v", err)
	}
	c.st.ClientID = "pre-reset"
	c.st.ClientToken = "pre-reset-tok"
	if err := c.saveState(); err != nil {
		t.Fatalf("saveState: %v", err)
	}
	c.resetIdentity()
	if c.st.ClientID != "" || c.st.ClientToken != "" {
		t.Fatal("resetIdentity did not clear in-memory identity")
	}
	// Reload: the sig on the empty state must be valid.
	c2, err := New(cc, dataDir, "0.1.0", nil)
	if err != nil {
		t.Fatalf("reload after reset: %v", err)
	}
	if c2.st.ClientID != "" {
		t.Fatalf("reloaded id should be empty after reset, got %q", c2.st.ClientID)
	}
}

// TestHMACSHA256 is a smoke test for the HMAC primitive used in state signing.
func TestHMACSHA256(t *testing.T) {
	key := []byte("secret")
	data := []byte("hello world")
	mac := hmacSHA256(key, data)
	if len(mac) != 32 {
		t.Fatalf("HMAC-SHA-256 must be 32 bytes, got %d", len(mac))
	}
	// Deterministic: same inputs = same output.
	mac2 := hmacSHA256(key, data)
	for i := range mac {
		if mac[i] != mac2[i] {
			t.Fatal("HMAC is not deterministic")
		}
	}
	// Different key = different output.
	mac3 := hmacSHA256([]byte("wrong"), data)
	equal := true
	for i := range mac {
		if mac[i] != mac3[i] {
			equal = false
			break
		}
	}
	if equal {
		t.Fatal("different keys should produce different HMACs")
	}
}

func TestSigningRoundTrip(t *testing.T) {
	pubB64, privB64, _ := updater.GenerateKeypair()
	priv, err := signing.ParsePrivateKey(privB64)
	if err != nil {
		t.Fatalf("ParsePrivateKey: %v", err)
	}
	pub, err := signing.ParsePublicKey(pubB64)
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	data := []byte(`{"proxy_addr":"127.0.0.1:8080"}`)
	sig := signing.Sign(priv, data)
	if !signing.Verify(pub, data, sig) {
		t.Fatal("valid signature failed to verify")
	}
	if signing.Verify(pub, []byte("tampered"), sig) {
		t.Fatal("signature verified over tampered data")
	}
}
