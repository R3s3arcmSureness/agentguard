package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"agentguard/internal/config"
)

// signer holds a test keypair and signs artifacts the way the server would.
type signer struct {
	pubB64 string
	priv   ed25519.PrivateKey
}

func newSigner(t *testing.T) signer {
	t.Helper()
	pubB64, privB64, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(privB64)
	if err != nil {
		t.Fatalf("decode priv: %v", err)
	}
	return signer{pubB64: pubB64, priv: ed25519.PrivateKey(raw)}
}

func (s signer) artifact(url string, data []byte) Artifact {
	sum := sha256.Sum256(data)
	return Artifact{
		URL:       url,
		SHA256:    hex.EncodeToString(sum[:]),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, sum[:])),
	}
}

// testServer serves a manifest plus arbitrary artifact paths.
type testServer struct {
	*httptest.Server
	files map[string][]byte
}

func newTestServer(t *testing.T) *testServer {
	t.Helper()
	ts := &testServer{files: map[string][]byte{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		data, ok := ts.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	})
	ts.Server = httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

func (ts *testServer) put(path string, data []byte) string {
	ts.files[path] = data
	return ts.URL + path
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.1.0", "0.2.0", -1},
		{"0.2.0", "0.1.0", 1},
		{"1.0.0", "1.0.0", 0},
		{"v1.2.0", "1.2.0", 0},
		{"1.2", "1.2.0", 0},
		{"1.10.0", "1.9.0", 1},
		{"2.0.0", "1.99.99", 1},
	}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compareVersions(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestVerifyArtifact(t *testing.T) {
	s := newSigner(t)
	u, err := New(config.UpdateConfig{PublicKey: s.pubB64}, "0.1.0", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	data := []byte("hello world payload")
	art := s.artifact("http://x/f", data)

	if err := u.verifyArtifact(data, art); err != nil {
		t.Fatalf("valid artifact rejected: %v", err)
	}

	// Tampered data → hash mismatch.
	if err := u.verifyArtifact([]byte("tampered"), art); err == nil {
		t.Error("tampered data accepted")
	}

	// Correct hash but signature under a different key → rejected.
	other := newSigner(t)
	forged := other.artifact("http://x/f", data)
	forged.SHA256 = art.SHA256 // keep matching hash, only signature is wrong
	if err := u.verifyArtifact(data, forged); err == nil {
		t.Error("forged signature accepted")
	}
}

func TestNewRejectsBadPublicKey(t *testing.T) {
	if _, err := New(config.UpdateConfig{PublicKey: "not-base64!!"}, "0.1.0", nil); err == nil {
		t.Error("expected error for invalid base64 public key")
	}
	if _, err := New(config.UpdateConfig{PublicKey: base64.StdEncoding.EncodeToString([]byte("short"))}, "0.1.0", nil); err == nil {
		t.Error("expected error for wrong-length public key")
	}
}

func TestRunUpToDate(t *testing.T) {
	s := newSigner(t)
	ts := newTestServer(t)
	manURL := ts.put("/manifest.json", mustJSON(t, Manifest{Version: "0.1.0"}))

	u, err := New(config.UpdateConfig{
		ManifestURL: manURL,
		PublicKey:   s.pubB64,
		ApplyBinary: true,
		ApplyConfig: true,
	}, "0.1.0", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	res, err := u.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.UpToDate || res.BinaryUpdated || res.ConfigUpdated {
		t.Errorf("expected no-op up-to-date result, got %+v", res)
	}
}

func TestRunAppliesConfig(t *testing.T) {
	s := newSigner(t)
	ts := newTestServer(t)

	newCfg := config.Default()
	newCfg.ProxyAddr = "127.0.0.1:9999"
	cfgBytes := mustJSON(t, newCfg)
	cfgURL := ts.put("/config.json", cfgBytes)

	man := Manifest{
		Version: "0.2.0",
		Config:  ptr(s.artifact(cfgURL, cfgBytes)),
	}
	manURL := ts.put("/manifest.json", mustJSON(t, man))

	dst := filepath.Join(t.TempDir(), "config.json")
	u, err := New(config.UpdateConfig{
		ManifestURL: manURL,
		PublicKey:   s.pubB64,
		ApplyConfig: true,
		ConfigPath:  dst,
	}, "0.1.0", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	res, err := u.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.ConfigUpdated {
		t.Fatalf("config not updated: %+v", res)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read written config: %v", err)
	}
	if string(got) != string(cfgBytes) {
		t.Error("written config bytes differ from signed bytes")
	}
}

func TestRunRejectsInvalidConfig(t *testing.T) {
	s := newSigner(t)
	ts := newTestServer(t)

	// Valid JSON but invalid config (bad action) must be rejected by Validate.
	bad := []byte(`{"proxy_addr":"127.0.0.1:8899","guardrails":{"on_secret":"nonsense"}}`)
	cfgURL := ts.put("/config.json", bad)
	man := Manifest{Version: "0.2.0", Config: ptr(s.artifact(cfgURL, bad))}
	manURL := ts.put("/manifest.json", mustJSON(t, man))

	dst := filepath.Join(t.TempDir(), "config.json")
	u, err := New(config.UpdateConfig{
		ManifestURL: manURL,
		PublicKey:   s.pubB64,
		ApplyConfig: true,
		ConfigPath:  dst,
	}, "0.1.0", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := u.Run(context.Background()); err == nil {
		t.Error("expected error applying invalid config")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Error("invalid config should not have been written")
	}
}

func TestRunReplacesBinary(t *testing.T) {
	s := newSigner(t)
	ts := newTestServer(t)

	newBinary := []byte("BRAND NEW BINARY CONTENT")
	binURL := ts.put("/binary", newBinary)
	man := Manifest{
		Version:  "0.2.0",
		Binaries: map[string]Artifact{platformKey(): s.artifact(binURL, newBinary)},
	}
	manURL := ts.put("/manifest.json", mustJSON(t, man))

	fakeExe := filepath.Join(t.TempDir(), "agentguard-exe")
	if err := os.WriteFile(fakeExe, []byte("OLD BINARY"), 0o755); err != nil {
		t.Fatalf("seed fake exe: %v", err)
	}

	u, err := New(config.UpdateConfig{
		ManifestURL: manURL,
		PublicKey:   s.pubB64,
		ApplyBinary: true,
	}, "0.1.0", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	u.exePath = fakeExe

	res, err := u.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.BinaryUpdated || !res.RestartRequired {
		t.Fatalf("binary not updated: %+v", res)
	}
	got, err := os.ReadFile(fakeExe)
	if err != nil {
		t.Fatalf("read replaced exe: %v", err)
	}
	if string(got) != string(newBinary) {
		t.Error("executable not replaced with new bytes")
	}
}

func TestRunDetectsTamperedBinary(t *testing.T) {
	s := newSigner(t)
	ts := newTestServer(t)

	signed := []byte("legit binary")
	art := s.artifact(ts.URL+"/binary", signed)
	// Server actually serves different bytes than were signed.
	ts.put("/binary", []byte("evil binary"))
	man := Manifest{
		Version:  "0.2.0",
		Binaries: map[string]Artifact{platformKey(): art},
	}
	manURL := ts.put("/manifest.json", mustJSON(t, man))

	fakeExe := filepath.Join(t.TempDir(), "agentguard-exe")
	if err := os.WriteFile(fakeExe, []byte("OLD BINARY"), 0o755); err != nil {
		t.Fatalf("seed fake exe: %v", err)
	}

	u, err := New(config.UpdateConfig{
		ManifestURL: manURL,
		PublicKey:   s.pubB64,
		ApplyBinary: true,
	}, "0.1.0", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	u.exePath = fakeExe

	if _, err := u.Run(context.Background()); err == nil {
		t.Error("expected error for tampered binary")
	}
	got, _ := os.ReadFile(fakeExe)
	if string(got) != "OLD BINARY" {
		t.Error("executable was replaced despite verification failure")
	}
}

func TestSignFileRoundTrip(t *testing.T) {
	pubB64, privB64, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	f := filepath.Join(t.TempDir(), "artifact.bin")
	data := []byte("some artifact bytes")
	if err := os.WriteFile(f, data, 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	shaHex, sigB64, err := SignFile(privB64, f)
	if err != nil {
		t.Fatalf("SignFile: %v", err)
	}
	u, err := New(config.UpdateConfig{PublicKey: pubB64}, "0.1.0", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := u.verifyArtifact(data, Artifact{SHA256: shaHex, Signature: sigB64}); err != nil {
		t.Errorf("SignFile output failed verification: %v", err)
	}
}

func ptr[T any](v T) *T { return &v }
