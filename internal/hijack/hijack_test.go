package hijack

import (
	"os"
	"strings"
	"testing"
)

func envMap(assignments []string) map[string]string {
	m := make(map[string]string, len(assignments))
	for _, kv := range assignments {
		if i := strings.IndexByte(kv, '='); i >= 0 {
			m[kv[:i]] = kv[i+1:]
		}
	}
	return m
}

func TestProxyEnvSetsProxyVars(t *testing.T) {
	env := envMap(ProxyEnv("127.0.0.1:8080", ""))
	want := "http://127.0.0.1:8080"
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"} {
		if env[k] != want {
			t.Errorf("%s = %q, want %q", k, env[k], want)
		}
	}
}

func TestProxyEnvOmitsCAWhenEmpty(t *testing.T) {
	env := envMap(ProxyEnv("127.0.0.1:8080", ""))
	for _, k := range []string{"NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO"} {
		if _, ok := env[k]; ok {
			t.Errorf("CA var %s should be absent when caCertPath is empty", k)
		}
	}
}

func TestProxyEnvSetsCAVars(t *testing.T) {
	const ca = "/tmp/agentguard-ca.pem"
	env := envMap(ProxyEnv("127.0.0.1:8080", ca))
	for _, k := range []string{"NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO"} {
		if env[k] != ca {
			t.Errorf("%s = %q, want %q", k, env[k], ca)
		}
	}
}

func TestCommandInheritsEnvAndInjectsProxy(t *testing.T) {
	cmd := Command("127.0.0.1:9000", "/tmp/ca.pem", "someprog", []string{"a", "b"})
	if cmd.Args[0] != "someprog" || len(cmd.Args) != 3 {
		t.Fatalf("unexpected args: %v", cmd.Args)
	}
	env := envMap(cmd.Env)
	if env["HTTPS_PROXY"] != "http://127.0.0.1:9000" {
		t.Errorf("HTTPS_PROXY = %q, want injected proxy", env["HTTPS_PROXY"])
	}
	if env["NODE_EXTRA_CA_CERTS"] != "/tmp/ca.pem" {
		t.Errorf("NODE_EXTRA_CA_CERTS = %q, want CA path", env["NODE_EXTRA_CA_CERTS"])
	}
	// The child env must extend, not replace, the current environment. Pick a
	// var that is virtually always present in the process environment.
	if len(os.Environ()) > 0 && len(cmd.Env) <= len(ProxyEnv("127.0.0.1:9000", "/tmp/ca.pem")) {
		t.Errorf("cmd.Env (%d) should extend os.Environ (%d)", len(cmd.Env), len(os.Environ()))
	}
}

func TestCommandDeduplicatesEnv(t *testing.T) {
	old := os.Getenv("HTTPS_PROXY")
	os.Setenv("HTTPS_PROXY", "http://old.example.com")
	defer os.Setenv("HTTPS_PROXY", old)

	cmd := Command("127.0.0.1:9000", "/tmp/ca.pem", "someprog", nil)
	env := envMap(cmd.Env)
	if env["HTTPS_PROXY"] != "http://127.0.0.1:9000" {
		t.Fatalf("injected HTTPS_PROXY should override parent value, got %q", env["HTTPS_PROXY"])
	}

	// ProxyEnv returns both HTTPS_PROXY and https_proxy for cross-platform
	// compatibility; mergeEnv strips the parent's entry so only the two
	// injected entries remain.
	count := 0
	for _, e := range cmd.Env {
		if strings.HasPrefix(strings.ToLower(e), "https_proxy=") {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("expected 2 HTTPS_PROXY entries (upper + lower), got %d", count)
	}
}
