package proxy

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLeafForCertificateHasCorrectLeaf(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}

	tc, err := ca.LeafFor("example.com")
	if err != nil {
		t.Fatalf("LeafFor: %v", err)
	}

	if tc.Leaf == nil {
		t.Fatal("Leaf field must not be nil")
	}
	if tc.Leaf.IsCA {
		t.Fatal("Leaf.IsCA must be false for a leaf certificate")
	}
	if tc.Leaf.Subject.CommonName != "example.com" {
		t.Fatalf("Leaf.Subject.CommonName = %q, want %q", tc.Leaf.Subject.CommonName, "example.com")
	}
}

func TestLoadOrCreateCAReusesExisting(t *testing.T) {
	dir := t.TempDir()
	ca1, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatalf("first LoadOrCreateCA: %v", err)
	}
	_ = ca1

	ca2, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatalf("second LoadOrCreateCA: %v", err)
	}

	// Both should produce the same CA cert PEM.
	if string(ca1.CertPEM()) != string(ca2.CertPEM()) {
		t.Fatal("re-loaded CA cert PEM differs from the original")
	}
}

func TestLoadOrCreateCADirCreated(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new-subdir", "ca")
	_, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateCA in new dir: %v", err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("CA dir should exist after LoadOrCreateCA: %v", err)
	}
}

func TestLeafForIPSAN(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}
	tc, err := ca.LeafFor("127.0.0.1")
	if err != nil {
		t.Fatalf("LeafFor: %v", err)
	}
	if len(tc.Leaf.IPAddresses) == 0 {
		t.Fatal("expected IP SANs for IP endpoint")
	}
	if len(tc.Leaf.DNSNames) != 0 {
		t.Fatalf("expected no DNS SANs for IP endpoint, got %v", tc.Leaf.DNSNames)
	}
}

func TestLeafCacheExpires(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}
	tc1, err := ca.LeafFor("cache.example.com")
	if err != nil {
		t.Fatalf("LeafFor: %v", err)
	}
	// Force the cache entry to expire.
	ca.mu.Lock()
	ca.cache["cache.example.com"] = leafCacheEntry{cert: tc1, exp: time.Now().Add(-time.Second)}
	ca.mu.Unlock()

	tc2, err := ca.LeafFor("cache.example.com")
	if err != nil {
		t.Fatalf("LeafFor after expiry: %v", err)
	}
	if tc1 == tc2 {
		t.Fatal("expected a new leaf certificate after cache expiry")
	}
}
