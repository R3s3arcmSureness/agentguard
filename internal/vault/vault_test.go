package vault

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func openTemp(t *testing.T) *Vault {
	t.Helper()
	v, err := Open(filepath.Join(t.TempDir(), "vault.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { v.Close() })
	return v
}

// TestTokenizeRestore verifies a value round-trips: tokenize then restore
// returns the original, and the same value always maps to the same token.
func TestTokenizeRestore(t *testing.T) {
	v := openTemp(t)
	secret := "sk-abcdefghijklmnopqrstuvwxyz012345"

	tok, err := v.Tokenize(secret, "secret")
	if err != nil {
		t.Fatalf("Tokenize: %v", err)
	}
	if !tokenRe.MatchString(tok) {
		t.Fatalf("token %q does not match expected shape", tok)
	}
	// Deterministic: same input -> same token.
	if tok2, _ := v.Tokenize(secret, "secret"); tok2 != tok {
		t.Fatalf("tokenize not deterministic: %q vs %q", tok, tok2)
	}
	orig, ok, err := v.Restore(tok)
	if err != nil || !ok || orig != secret {
		t.Fatalf("Restore(%q) = %q,%v,%v want %q,true,nil", tok, orig, ok, err, secret)
	}
}

// TestRestoreUnknown verifies token-shaped strings that were never issued do
// not resolve.
func TestRestoreUnknown(t *testing.T) {
	v := openTemp(t)
	if _, ok, err := v.Restore("AGV_0000000000000000"); ok || err != nil {
		t.Fatalf("unknown token should miss, got ok=%v err=%v", ok, err)
	}
}

// TestDetokenize verifies tokens embedded in a larger body are restored while
// surrounding text and unknown tokens are left intact.
func TestDetokenize(t *testing.T) {
	v := openTemp(t)
	email := "alice@example.com"
	tok, _ := v.Tokenize(email, "pii")

	body := []byte("The user " + tok + " and unknown AGV_ffffffffffffffff remain.")
	got := string(v.Detokenize(body))
	if !strings.Contains(got, email) {
		t.Fatalf("detokenize did not restore email: %q", got)
	}
	if !strings.Contains(got, "AGV_ffffffffffffffff") {
		t.Fatalf("unknown token should be left as-is: %q", got)
	}
}

// TestTokenRegexAnchored verifies the regex only matches whole tokens, not
// substrings embedded in a larger word.
func TestTokenRegexAnchored(t *testing.T) {
	cases := []struct {
		s     string
		match bool
	}{
		{"AGV_0000000000000000", true},
		{"prefixAGV_0000000000000000", false},
		{"AGV_0000000000000000suffix", false},
		{"xAGV_0000000000000000y", false},
	}
	for _, c := range cases {
		if tokenRe.MatchString(c.s) != c.match {
			t.Errorf("MatchString(%q) = %v, want %v", c.s, !c.match, c.match)
		}
	}
}

// TestDetokenizeConcurrent exercises concurrent restoration (proxy handles many
// interactions at once) to catch data races and lock contention.
func TestDetokenizeConcurrent(t *testing.T) {
	v := openTemp(t)
	tok, _ := v.Tokenize("13800138000", "pii")
	body := []byte("phone " + tok)

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !strings.Contains(string(v.Detokenize(body)), "13800138000") {
				t.Error("concurrent detokenize failed to restore")
			}
		}()
	}
	wg.Wait()
}
