// Package updater implements AgentGuard's signed auto-update client. It polls a
// server-hosted JSON manifest and can apply a newer binary and/or config after
// verifying each artifact against a SHA-256 hash and an Ed25519 signature over
// that hash. See config.UpdateConfig for the security model and its limits.
package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"agentguard/internal/audit"
	"agentguard/internal/config"
	"agentguard/internal/core"
)

// maxManifestBytes bounds the manifest response so a hostile server cannot
// exhaust memory with an unbounded body.
const maxManifestBytes = 1 << 20 // 1 MiB

// maxArtifactBytes bounds a single downloaded artifact (binary or config).
const maxArtifactBytes = 512 << 20 // 512 MiB

// Artifact describes one downloadable, signed file in the manifest.
type Artifact struct {
	// URL is where the file is fetched from (should be HTTPS).
	URL string `json:"url"`
	// SHA256 is the lowercase hex SHA-256 of the file's bytes.
	SHA256 string `json:"sha256"`
	// Signature is the base64 Ed25519 signature over the 32-byte SHA-256 digest.
	Signature string `json:"signature"`
	// Version is an optional per-artifact label (informational).
	Version string `json:"version,omitempty"`
}

// Manifest is the server-hosted update descriptor.
type Manifest struct {
	// Version is the release version this manifest describes. An update is only
	// applied when this is strictly newer than the running binary's version,
	// which prevents downgrade/rollback attacks.
	Version string `json:"version"`
	// Binaries maps "GOOS/GOARCH" (e.g. "windows/amd64") to its artifact.
	Binaries map[string]Artifact `json:"binaries"`
	// Config, when present, is the downloadable client configuration.
	Config *Artifact `json:"config,omitempty"`
}

// Updater performs signed update checks against a manifest URL.
type Updater struct {
	cfg     config.UpdateConfig
	version string
	pubKey  ed25519.PublicKey
	client  *http.Client
	audit   *audit.Logger // may be nil (e.g. CLI one-shot without a log sink)

	// exePath overrides the target of a binary replace. Empty means resolve the
	// running executable via os.Executable. Set in tests.
	exePath string
}

// Result summarizes what a single Run did.
type Result struct {
	ManifestVersion string
	BinaryUpdated   bool
	ConfigUpdated   bool
	RestartRequired bool
	// UpToDate is true when the manifest was not newer than the running version.
	UpToDate bool
}

// New builds an Updater. It decodes and validates the configured Ed25519 public
// key up front so a misconfigured key fails fast rather than at first check.
func New(cfg config.UpdateConfig, currentVersion string, auditLog *audit.Logger) (*Updater, error) {
	pub, err := decodePublicKey(cfg.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Updater{
		cfg:     cfg,
		version: currentVersion,
		pubKey:  pub,
		// No client-level timeout: per-request context timeouts bound
		// individual operations (30s for manifest, 10min for artifacts)
		// without the client capping a long binary download.
		client:  &http.Client{Timeout: 0},
		audit:   auditLog,
	}, nil
}

// Run performs one check-and-apply cycle. It fetches the manifest, skips when
// it is not newer than the running version, and otherwise applies the enabled
// artifacts (config and/or binary). Partial successes emit audit events even
// when a later step returns an error.
func (u *Updater) Run(ctx context.Context) (Result, error) {
	var res Result

	man, err := u.fetchManifest(ctx)
	if err != nil {
		u.emit("update.error", core.SeverityHigh, "fetch manifest: "+err.Error())
		return res, err
	}
	res.ManifestVersion = man.Version

	if compareVersions(man.Version, u.version) <= 0 {
		res.UpToDate = true
		u.emit("update.uptodate", core.SeverityInfo,
			fmt.Sprintf("running %s, manifest %s: no update", u.version, man.Version))
		return res, nil
	}
	u.emit("update.available", core.SeverityInfo,
		fmt.Sprintf("update %s available (running %s)", man.Version, u.version))

	// Config first: it is cheap and does not require a restart.
	if u.cfg.ApplyConfig && u.cfg.ConfigPath != "" && man.Config != nil {
		if err := u.applyConfig(ctx, *man.Config); err != nil {
			u.emit("update.error", core.SeverityHigh, "apply config: "+err.Error())
			return res, err
		}
		res.ConfigUpdated = true
		u.emit("update.config", core.SeverityMedium, "client config updated to "+man.Version)
	}

	if u.cfg.ApplyBinary {
		art, ok := man.Binaries[platformKey()]
		if !ok {
			u.emit("update.error", core.SeverityHigh, "manifest has no binary for "+platformKey())
			return res, fmt.Errorf("manifest has no binary for %s", platformKey())
		}
		if err := u.applyBinary(ctx, art); err != nil {
			u.emit("update.error", core.SeverityHigh, "apply binary: "+err.Error())
			return res, err
		}
		res.BinaryUpdated = true
		res.RestartRequired = true
		u.emit("update.binary", core.SeverityHigh,
			"binary updated to "+man.Version+"; restart required to take effect")
	}

	return res, nil
}

// fetchManifest downloads and parses the JSON manifest.
func (u *Updater) fetchManifest(ctx context.Context) (*Manifest, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	data, err := u.download(reqCtx, u.cfg.ManifestURL, maxManifestBytes)
	if err != nil {
		return nil, err
	}
	var man Manifest
	if err := json.Unmarshal(data, &man); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	if man.Version == "" {
		return nil, fmt.Errorf("manifest missing version")
	}
	return &man, nil
}

// applyConfig downloads, verifies, validates, and atomically writes a new config
// to the configured path. The verified bytes are written verbatim so the file
// on disk matches exactly what was signed.
func (u *Updater) applyConfig(ctx context.Context, art Artifact) error {
	data, err := u.fetchArtifact(ctx, art)
	if err != nil {
		return err
	}
	cfg := config.Default()
	if err := json.Unmarshal(data, cfg); err != nil {
		return fmt.Errorf("parse updated config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("validate updated config: %w", err)
	}
	return atomicWrite(u.cfg.ConfigPath, data, 0o600)
}

// applyBinary downloads, verifies, and replaces the running executable.
func (u *Updater) applyBinary(ctx context.Context, art Artifact) error {
	data, err := u.fetchArtifact(ctx, art)
	if err != nil {
		return err
	}
	return u.replaceExecutable(data)
}

// fetchArtifact downloads an artifact and verifies its hash + signature.
func (u *Updater) fetchArtifact(ctx context.Context, art Artifact) ([]byte, error) {
	if art.URL == "" {
		return nil, fmt.Errorf("artifact has no url")
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	data, err := u.download(reqCtx, art.URL, maxArtifactBytes)
	if err != nil {
		return nil, err
	}
	if err := u.verifyArtifact(data, art); err != nil {
		return nil, err
	}
	return data, nil
}

// verifyArtifact checks that data matches the artifact's SHA-256 hash and that
// the Ed25519 signature over that digest is valid under the configured key.
func (u *Updater) verifyArtifact(data []byte, art Artifact) error {
	sum := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(art.SHA256)) {
		return fmt.Errorf("sha256 mismatch: manifest %q, downloaded %s", art.SHA256, hex.EncodeToString(sum[:]))
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(art.Signature))
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	if !ed25519.Verify(u.pubKey, sum[:], sig) {
		return fmt.Errorf("signature verification failed")
	}
	return nil
}

// download GETs url and returns up to max bytes, erroring if the body exceeds
// max or the status is not 200.
func (u *Updater) download(ctx context.Context, url string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: unexpected status %s", url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("GET %s: response exceeds %d bytes", url, max)
	}
	return data, nil
}

// replaceExecutable atomically swaps the running executable for newBinary.
//
// A running executable cannot be overwritten in place on Windows (and the
// rename-based swap is the safest option on Unix too), so we: write the new
// bytes to a temp file in the same directory, rename the current executable to
// "<exe>.old", then rename the new file into place. On failure the original is
// renamed back. The ".old" file is removed best-effort — on Windows it cannot
// be deleted while the old image is still mapped, so CleanupStale clears it on
// the next startup. A restart is required for the new binary to run.
func (u *Updater) replaceExecutable(newBinary []byte) error {
	exe := u.exePath
	if exe == "" {
		p, err := os.Executable()
		if err != nil {
			return fmt.Errorf("locate executable: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			p = resolved
		}
		exe = p
	}

	dir := filepath.Dir(exe)
	tmp, err := os.CreateTemp(dir, ".agentguard-new-*")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(newBinary); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("write temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("close temp: %w", err)
	}
	if err := os.Chmod(tmpName, 0o755); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("chmod temp: %w", err)
	}

	// Use a unique old-name so a stale locked .old from a previous run cannot
	// block the rename on Windows. CleanupStale removes any exe.old.* leftover
	// on the next startup.
	old := fmt.Sprintf("%s.old.%d.%d", exe, os.Getpid(), time.Now().UnixNano())
	if err := os.Rename(exe, old); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("rename current executable: %w", err)
	}
	if err := os.Rename(tmpName, exe); err != nil {
		os.Rename(old, exe) // roll back
		os.Remove(tmpName)
		return fmt.Errorf("install new executable: %w", err)
	}
	os.Remove(old) // best-effort; on Windows removed by CleanupStale next start
	return nil
}

// CleanupStale removes any "<exe>.old.*" leftover a prior binary update may
// have been unable to delete (notably on Windows). Safe to call on every
// startup.
func CleanupStale() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	matches, _ := filepath.Glob(exe + ".old.*")
	for _, m := range matches {
		os.Remove(m)
	}
}

func (u *Updater) emit(event string, sev core.Severity, reason string) {
	if u.audit == nil {
		return
	}
	u.audit.Emit(audit.Event{
		Time:     time.Now(),
		Event:    event,
		Severity: sev,
		Reason:   reason,
	})
}

// decodePublicKey base64-decodes an Ed25519 public key and checks its length.
func decodePublicKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("decode update public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("update public key must be %d bytes, got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// platformKey is the manifest key for the running platform, e.g. "linux/amd64".
func platformKey() string {
	return runtime.GOOS + "/" + runtime.GOARCH
}

// atomicWrite writes data to a temp file in path's directory then renames it
// over path, so a reader never observes a partially written file.
func atomicWrite(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".agentguard-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

// compareVersions returns -1, 0, or 1 as a is less than, equal to, or greater
// than b. Versions are dot-separated; numeric segments compare numerically and
// non-numeric segments fall back to lexical comparison. A leading "v" is
// ignored so "v1.2.0" and "1.2.0" compare equal.
func compareVersions(a, b string) int {
	as := strings.Split(strings.TrimPrefix(strings.TrimSpace(a), "v"), ".")
	bs := strings.Split(strings.TrimPrefix(strings.TrimSpace(b), "v"), ".")
	n := len(as)
	if len(bs) > n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		// Missing trailing segments count as "0" so "1.2" == "1.2.0".
		av, bv := "0", "0"
		if i < len(as) && as[i] != "" {
			av = as[i]
		}
		if i < len(bs) && bs[i] != "" {
			bv = bs[i]
		}
		ai, aerr := strconv.Atoi(av)
		bi, berr := strconv.Atoi(bv)
		if aerr == nil && berr == nil {
			if ai < bi {
				return -1
			}
			if ai > bi {
				return 1
			}
			continue
		}
		if c := strings.Compare(av, bv); c != 0 {
			return c
		}
	}
	return 0
}

// GenerateKeypair creates a new Ed25519 keypair and returns both keys as
// standard base64 strings. The public key goes in a client's update.public_key
// config; the private key must be kept secret on the update server for signing.
func GenerateKeypair() (publicKeyB64, privateKeyB64 string, err error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(priv), nil
}

// SignFile computes the SHA-256 (hex) of the file at path and an Ed25519
// signature (base64) over that digest, using the base64 private key. These are
// the "sha256" and "signature" values to place in a manifest artifact.
func SignFile(privateKeyB64, path string) (sha256Hex, signatureB64 string, err error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privateKeyB64))
	if err != nil {
		return "", "", fmt.Errorf("decode private key: %w", err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return "", "", fmt.Errorf("private key must be %d bytes, got %d", ed25519.PrivateKeySize, len(raw))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(data)
	sig := ed25519.Sign(ed25519.PrivateKey(raw), sum[:])
	return hex.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString(sig), nil
}
