// Package vault provides a reversible-redaction token store. Sensitive spans
// found in outbound (client -> LLM) traffic are replaced with stable, opaque
// tokens before the request leaves the host; the original values are persisted
// in a local SQLite database. When the LLM response echoes a token back, the
// proxy restores the real value before handing the response to the (trusted)
// Agent. This lets AgentGuard keep secrets/PII away from third-party model
// providers while preserving end-to-end usefulness for the local Agent.
//
// The database is a pure-Go SQLite file (modernc.org/sqlite, no cgo), so it
// builds and runs on every target platform without a C toolchain.
package vault

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"regexp"
	"time"

	_ "modernc.org/sqlite"
)

// tokenRe matches the tokens Tokenize emits: "AGV_" + 16 lowercase hex chars.
// Word boundaries prevent matching a token that is embedded in a larger
// identifier, while keeping the token itself intact through an LLM round-trip.
var tokenRe = regexp.MustCompile(`\bAGV_[0-9a-f]{16}\b`)

// Vault is a SQLite-backed token <-> original-value store, safe for concurrent
// use by the proxy's many in-flight interactions.
type Vault struct {
	db *sql.DB
}

// Open opens (creating if needed) the SQLite vault at path and ensures the
// schema exists. WAL mode + a busy timeout keep concurrent readers/writers from
// tripping over "database is locked" under proxy load.
func Open(path string) (*Vault, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open vault %q: %w", path, err)
	}
	// Concurrent map/PRAGMA setup: a single writer connection avoids lock
	// churn, while WAL still allows readers to proceed.
	if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL;`); err != nil {
		db.Close()
		return nil, fmt.Errorf("vault pragma: %w", err)
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS tokens (
		token      TEXT PRIMARY KEY,
		original   TEXT NOT NULL,
		category   TEXT,
		created_at INTEGER NOT NULL
	)`); err != nil {
		db.Close()
		return nil, fmt.Errorf("vault schema: %w", err)
	}
	return &Vault{db: db}, nil
}

// Close releases the underlying database handle.
func (v *Vault) Close() error {
	if v == nil || v.db == nil {
		return nil
	}
	return v.db.Close()
}

// tokenFor derives a stable token from the original value so the same secret
// always maps to the same token (consistent for the model, and naturally
// de-duplicated in storage). 64 bits of the SHA-256 digest make collisions
// between distinct originals negligible.
func tokenFor(original string) string {
	sum := sha256.Sum256([]byte(original))
	return "AGV_" + hex.EncodeToString(sum[:8])
}

// Tokenize returns the stable token for original, persisting the mapping. The
// same original always yields the same token; re-tokenizing is idempotent.
// A hash collision between two distinct originals is detected and reported as
// an error rather than silently returning the wrong value.
func (v *Vault) Tokenize(original, category string) (string, error) {
	token := tokenFor(original)
	if _, err := v.db.Exec(
		`INSERT OR IGNORE INTO tokens(token, original, category, created_at) VALUES(?,?,?,?)`,
		token, original, category, time.Now().Unix(),
	); err != nil {
		return "", fmt.Errorf("vault tokenize: %w", err)
	}
	// Verify the stored mapping belongs to this original, not a hash collision.
	var stored string
	if err := v.db.QueryRow(`SELECT original FROM tokens WHERE token = ?`, token).Scan(&stored); err != nil {
		return "", fmt.Errorf("vault tokenize verify: %w", err)
	}
	if stored != original {
		return "", fmt.Errorf("vault token collision for token %s", token)
	}
	return token, nil
}

// Restore returns the original value for a token. ok is false when the token is
// unknown (e.g. text that merely looks like a token but was never issued).
func (v *Vault) Restore(token string) (original string, ok bool, err error) {
	row := v.db.QueryRow(`SELECT original FROM tokens WHERE token = ?`, token)
	switch err := row.Scan(&original); err {
	case nil:
		return original, true, nil
	case sql.ErrNoRows:
		return "", false, nil
	default:
		return "", false, fmt.Errorf("vault restore: %w", err)
	}
}

// Detokenize replaces every known token in body with its original value,
// leaving unknown token-shaped strings untouched. Unknown tokens and repeated
// tokens are resolved from a small local cache so a body echoing the same token
// many times costs at most one query per distinct token.
func (v *Vault) Detokenize(body []byte) []byte {
	if len(body) == 0 || !tokenRe.Match(body) {
		return body
	}
	resolved := map[string]string{}
	return tokenRe.ReplaceAllFunc(body, func(tok []byte) []byte {
		key := string(tok)
		if orig, seen := resolved[key]; seen {
			return []byte(orig)
		}
		orig, ok, err := v.Restore(key)
		if err != nil || !ok {
			resolved[key] = key // cache the miss; leave the token as-is
			return tok
		}
		resolved[key] = orig
		return []byte(orig)
	})
}
