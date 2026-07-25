package proxy

import (
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"agentguard/internal/config"
	"agentguard/internal/discovery"
	"agentguard/internal/guardrails"
	"agentguard/internal/pipeline"
	"agentguard/internal/policy"
)

// TestPlainProxyBlocksSecret spins up an upstream + the AgentGuard proxy and
// verifies a request carrying a secret is blocked with 403, while a clean
// request passes through to the upstream.
func TestPlainProxyBlocksSecret(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	cfg := config.Default()
	pipe := pipeline.New(cfg, policy.New(cfg.Policy), guardrails.NewScanner(cfg.Guardrails), nil, nil, nil)
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	px := New(cfg, pipe, discovery.NewRegistry(nil), ca)
	proxySrv := httptest.NewServer(px)
	defer proxySrv.Close()

	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	// Clean request -> passes through.
	resp, err := client.Post(upstream.URL, "text/plain", strings.NewReader("normal question"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "upstream-ok" {
		t.Fatalf("clean request should pass, got %d %q", resp.StatusCode, body)
	}

	// Secret-bearing request -> blocked at proxy.
	resp, err = client.Post(upstream.URL, "text/plain", strings.NewReader("key sk-abcdefghijklmnopqrstuvwxyz012345"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("secret request should be blocked with 403, got %d", resp.StatusCode)
	}
}

// TestResolveProvider verifies provider attribution: exact hosts, dot-delimited
// parent domains, port-carrying keys (e.g. Ollama), and that a bare suffix does
// not spuriously match a look-alike domain.
func TestResolveProvider(t *testing.T) {
	cfg := config.Default()
	px := New(cfg, nil, nil, nil)
	cases := []struct {
		host string
		want string
	}{
		{"api.openai.com", "OpenAI"},
		{"api.anthropic.com", "Anthropic"},
		{"ark.cn-beijing.volces.com", "Volcengine Ark"},   // exact
		{"maas-api.ml-platform.volces.com", "Volcengine Ark"}, // dot-parent of volces.com
		{"127.0.0.1", "Ollama (local)"},                    // key "127.0.0.1:11434", port stripped
		{"localhost", "Ollama (local)"},                    // key "localhost:11434"
		{"notopenai.com", "unknown"},                        // must NOT match "openai.com"
		{"example.com", "unknown"},
	}
	for _, c := range cases {
		if got := px.resolveProvider(c.host); got != c.want {
			t.Errorf("resolveProvider(%q) = %q, want %q", c.host, got, c.want)
		}
	}
}

// TestInspectableCT verifies text-like content types are buffered for
// inspection while binary types are marked for streaming passthrough.
func TestInspectableCT(t *testing.T) {
	cases := []struct {
		ct   string
		want bool
	}{
		{"", true},
		{"application/json", true},
		{"application/json; charset=utf-8", true},
		{"text/plain", true},
		{"text/event-stream", true},
		{"application/x-www-form-urlencoded", true},
		{"application/x-ndjson", true},
		{"application/xml", true},
		{"application/octet-stream", false},
		{"image/png", false},
		{"video/mp4", false},
		{"application/zip", false},
	}
	for _, c := range cases {
		h := http.Header{}
		if c.ct != "" {
			h.Set("Content-Type", c.ct)
		}
		if got := inspectableCT(h); got != c.want {
			t.Errorf("inspectableCT(%q) = %v, want %v", c.ct, got, c.want)
		}
	}
}

// TestInspectableRequestCT verifies that request-direction buffering also
// covers file-upload content types when file scanning is enabled, while other
// binary types are still streamed through.
func TestInspectableRequestCT(t *testing.T) {
	cfg := config.Default() // Guardrails.Enabled=true, ScanFiles=true
	px := New(cfg, nil, nil, nil)
	on := []string{"multipart/form-data; boundary=x", "image/png", "application/octet-stream", "application/json"}
	for _, ct := range on {
		h := http.Header{}
		h.Set("Content-Type", ct)
		if !px.inspectableRequestCT(h) {
			t.Errorf("with ScanFiles on, inspectableRequestCT(%q) = false, want true", ct)
		}
	}
	if px.inspectableRequestCT(headerCT("video/mp4")) {
		t.Errorf("video/mp4 should not be inspected even with ScanFiles on")
	}

	// With file scanning disabled it falls back to inspectableCT.
	cfg2 := config.Default()
	cfg2.Guardrails.ScanFiles = false
	px2 := New(cfg2, nil, nil, nil)
	for _, ct := range []string{"multipart/form-data; boundary=x", "image/png", "application/octet-stream"} {
		if px2.inspectableRequestCT(headerCT(ct)) {
			t.Errorf("with ScanFiles off, inspectableRequestCT(%q) = true, want false", ct)
		}
	}
	if !px2.inspectableRequestCT(headerCT("application/json")) {
		t.Errorf("json should always be inspectable")
	}
}

func headerCT(ct string) http.Header {
	h := http.Header{}
	h.Set("Content-Type", ct)
	return h
}

// TestProxyAuthorizationStripped verifies that Proxy-Authorization is not
// forwarded to the upstream origin server.
func TestProxyAuthorizationStripped(t *testing.T) {
	var gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Proxy-Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := config.Default()
	pipe := pipeline.New(cfg, policy.New(cfg.Policy), guardrails.NewScanner(cfg.Guardrails), nil, nil, nil)
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	px := New(cfg, pipe, discovery.NewRegistry(nil), ca)
	proxySrv := httptest.NewServer(px)
	defer proxySrv.Close()

	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	req, _ := http.NewRequest(http.MethodPost, upstream.URL, strings.NewReader("hi"))
	req.Header.Set("Proxy-Authorization", "Bearer secret-token")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if gotAuth != "" {
		t.Fatalf("Proxy-Authorization was forwarded upstream: %q", gotAuth)
	}
}

// TestBufferForInspection verifies the buffer/passthrough split at the size
// limit and that passthrough replays the full byte stream unmodified.
func TestBufferForInspection(t *testing.T) {
	// Within limit -> buffered, inspect=true.
	buf, rest, inspect, err := bufferForInspection(strings.NewReader("hello"), 10)
	if err != nil {
		t.Fatalf("small body: unexpected error %v", err)
	}
	if !inspect || rest != nil || string(buf) != "hello" {
		t.Fatalf("small body: inspect=%v rest=%v buf=%q", inspect, rest, buf)
	}

	// Over limit -> inspect=false, passthrough replays all bytes.
	full := strings.Repeat("A", 25)
	buf, rest, inspect, err = bufferForInspection(strings.NewReader(full), 10)
	if err != nil {
		t.Fatalf("oversized body: unexpected error %v", err)
	}
	if inspect {
		t.Fatalf("oversized body should not be inspected")
	}
	got, _ := io.ReadAll(passthroughBody(buf, rest))
	if string(got) != full {
		t.Fatalf("passthrough replay = %q (len %d), want len %d", got, len(got), len(full))
	}
}

// errReader is an io.Reader that always returns an error.
type errReader struct{ err error }

func (r *errReader) Read(p []byte) (int, error) { return 0, r.err }

func TestBufferForInspectionPropagatesReadError(t *testing.T) {
	wantErr := errors.New("boom")
	_, _, _, err := bufferForInspection(&errReader{err: wantErr}, 10)
	if err != wantErr {
		t.Fatalf("expected read error %v, got %v", wantErr, err)
	}
}

func TestBufferForInspectionNoOverflow(t *testing.T) {
	// max = MaxInt64 should not overflow and should treat the body as within
	// the (effectively unlimited) size bound.
	body := strings.NewReader("tiny")
	buf, rest, inspect, err := bufferForInspection(body, math.MaxInt64)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !inspect || rest != nil || string(buf) != "tiny" {
		t.Fatalf("expected buffered body, got inspect=%v rest=%v buf=%q", inspect, rest, buf)
	}
}

