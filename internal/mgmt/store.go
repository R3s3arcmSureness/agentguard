// Package mgmt implements AgentGuard's central management plane: an admin
// console + REST API where operators authenticate via enterprise SSO and manage
// enrolled client endpoints (view status, assign policies, push signed config).
//
// It is optional and off by default; a standalone single-host daemon never runs
// it. All persistence uses the same pure-Go SQLite (modernc.org/sqlite, no cgo)
// as the redaction vault, so the server binary stays single-file and portable.
package mgmt

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Store is the SQLite-backed persistence layer for the management server. It is
// safe for concurrent use by the HTTP handlers.
type Store struct {
	db *sql.DB
}

// Admin is an operator authenticated through SSO. The identity is keyed by
// provider + subject so the same person from the same IdP is one admin row.
type Admin struct {
	ID        string // "<provider>:<subject>"
	Provider  string
	Subject   string
	Name      string
	Email     string
	CreatedAt int64
	LastLogin int64
}

// Client is an enrolled endpoint daemon under central management.
type Client struct {
	ID        string
	Hostname  string
	Platform  string // GOOS/GOARCH
	Version   string
	PolicyID  string
	LastSeen  int64
	CreatedAt int64
}

// Policy is a named client configuration the server can assign and push.
type Policy struct {
	ID         string
	Name       string
	ConfigJSON string
	Version    int64
	UpdatedAt  int64
}

// OpenStore opens (creating if needed) the management database at path and
// ensures the schema exists. WAL + a busy timeout keep concurrent HTTP handlers
// from tripping over "database is locked".
func OpenStore(path string) (*Store, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create mgmt data dir %q: %w", dir, err)
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open mgmt store %q: %w", path, err)
	}
	if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL;`); err != nil {
		db.Close()
		return nil, fmt.Errorf("mgmt store pragma: %w", err)
	}
	schema := []string{
		`CREATE TABLE IF NOT EXISTS admins (
			id         TEXT PRIMARY KEY,
			provider   TEXT NOT NULL,
			subject    TEXT NOT NULL,
			name       TEXT,
			email      TEXT,
			password_hash TEXT,
			created_at INTEGER NOT NULL,
			last_login INTEGER
		)`,
		`CREATE TABLE IF NOT EXISTS sessions (
			id         TEXT PRIMARY KEY,
			admin_id   TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS clients (
			id          TEXT PRIMARY KEY,
			token_hash  TEXT NOT NULL,
			hostname    TEXT,
			platform    TEXT,
			version     TEXT,
			policy_id   TEXT,
			last_seen   INTEGER,
			created_at  INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS policies (
			id          TEXT PRIMARY KEY,
			name        TEXT NOT NULL,
			config_json TEXT NOT NULL,
			version     INTEGER NOT NULL,
			updated_at  INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS client_events (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			client_id  TEXT,
			event      TEXT,
			detail     TEXT,
			at         INTEGER NOT NULL
		)`,
		// settings is a small key/value store for runtime-editable configuration
		// (currently the SSO providers + console base URL) so an admin can change
		// it from the console and have it survive a restart.
		`CREATE TABLE IF NOT EXISTS settings (
			key   TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
		// sso_allow is the allowlist of enterprise-email addresses permitted to
		// sign in via SSO. It is the authorization layer on top of SSO
		// authentication: an IdP-authenticated user whose email is absent here is
		// refused. Emails are stored lower-cased for case-insensitive matching.
		`CREATE TABLE IF NOT EXISTS sso_allow (
			email      TEXT PRIMARY KEY,
			note       TEXT,
			created_at INTEGER NOT NULL
		)`,
	}
	for _, stmt := range schema {
		if _, err := db.Exec(stmt); err != nil {
			db.Close()
			return nil, fmt.Errorf("mgmt store schema: %w", err)
		}
	}
	// Migrate databases created before local-auth: add the password_hash column
	// if it is missing. A duplicate-column error means it already exists.
	if _, err := db.Exec(`ALTER TABLE admins ADD COLUMN password_hash TEXT`); err != nil &&
		!strings.Contains(err.Error(), "duplicate column name") {
		db.Close()
		return nil, fmt.Errorf("mgmt store migrate admins: %w", err)
	}
	return &Store{db: db}, nil
}

// Close releases the underlying database handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// UpsertAdmin records an SSO-authenticated operator, updating their profile and
// last-login timestamp. It is called on every successful login.
func (s *Store) UpsertAdmin(provider, subject, name, email string) (*Admin, error) {
	now := time.Now().Unix()
	id := provider + ":" + subject
	_, err := s.db.Exec(`
		INSERT INTO admins(id, provider, subject, name, email, created_at, last_login)
		VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, email=excluded.email, last_login=excluded.last_login`,
		id, provider, subject, name, email, now, now)
	if err != nil {
		return nil, fmt.Errorf("upsert admin: %w", err)
	}
	return &Admin{ID: id, Provider: provider, Subject: subject, Name: name, Email: email, LastLogin: now}, nil
}

// LocalProvider is the provider name used for built-in username/password admins,
// distinguishing them from SSO-authenticated operators in the admins table.
const LocalProvider = "local"

// ErrWrongPassword is returned by VerifyLocalAdmin / ChangeLocalPassword when a
// supplied password does not match the stored hash.
var ErrWrongPassword = errors.New("incorrect password")

// pbkdf2Iterations is the work factor for password hashing. Tuned to be costly
// enough to slow brute force while staying well under a login's latency budget.
const pbkdf2Iterations = 210000

// hashPassword derives a salted PBKDF2-HMAC-SHA256 hash and encodes it, with its
// parameters, as "pbkdf2-sha256$<iter>$<saltHex>$<hashHex>" so the format is
// self-describing and future iteration bumps stay verifiable.
func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("password salt: %w", err)
	}
	dk := pbkdf2SHA256([]byte(password), salt, pbkdf2Iterations, 32)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdf2Iterations, hex.EncodeToString(salt), hex.EncodeToString(dk)), nil
}

// verifyPassword reports whether password matches an encoded hash produced by
// hashPassword, using a constant-time comparison.
func verifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter <= 0 {
		return false
	}
	salt, err := hex.DecodeString(parts[2])
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(parts[3])
	if err != nil {
		return false
	}
	got := pbkdf2SHA256([]byte(password), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// pbkdf2SHA256 derives a key from password+salt using PBKDF2-HMAC-SHA256
// (RFC 2898). It is implemented here so the management server does not need
// an external x/crypto dependency.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	dk := make([]byte, 0, keyLen)
	blockLen := prf.Size()
	U := make([]byte, blockLen)
	T := make([]byte, blockLen)
	for block := 1; len(dk) < keyLen; block++ {
		prf.Reset()
		prf.Write(salt)
		var b [4]byte
		b[0] = byte(block >> 24)
		b[1] = byte(block >> 16)
		b[2] = byte(block >> 8)
		b[3] = byte(block)
		prf.Write(b[:])
		U = prf.Sum(U[:0])
		copy(T, U)
		for i := 1; i < iter; i++ {
			prf.Reset()
			prf.Write(U)
			U = prf.Sum(U[:0])
			for j := range T {
				T[j] ^= U[j]
			}
		}
		dk = append(dk, T...)
	}
	return dk[:keyLen]
}

// SeedDefaultAdmin creates the built-in username/password admin if it does not
// already exist. It is idempotent: on subsequent starts (or once the password
// has been changed) the existing account is left untouched. Returns true when a
// new admin was actually created.
func (s *Store) SeedDefaultAdmin(username, password string) (bool, error) {
	id := LocalProvider + ":" + username
	var exists int
	if err := s.db.QueryRow(`SELECT 1 FROM admins WHERE id = ?`, id).Scan(&exists); err == nil {
		return false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("seed admin lookup: %w", err)
	}
	hash, err := hashPassword(password)
	if err != nil {
		return false, err
	}
	now := time.Now().Unix()
	_, err = s.db.Exec(`
		INSERT INTO admins(id, provider, subject, name, email, password_hash, created_at, last_login)
		VALUES(?,?,?,?,?,?,?,?)`,
		id, LocalProvider, username, username, "", hash, now, 0)
	if err != nil {
		return false, fmt.Errorf("seed admin: %w", err)
	}
	return true, nil
}

// VerifyLocalAdmin authenticates a username/password pair against a local admin
// and, on success, records the login time and returns the admin. It returns
// ErrWrongPassword for both an unknown username and a bad password so callers
// cannot use the error to probe which usernames exist.
func (s *Store) VerifyLocalAdmin(username, password string) (*Admin, error) {
	id := LocalProvider + ":" + username
	var a Admin
	var hash sql.NullString
	err := s.db.QueryRow(`
		SELECT id, provider, subject, name, email, password_hash, created_at, last_login
		FROM admins WHERE id = ? AND provider = ?`, id, LocalProvider).
		Scan(&a.ID, &a.Provider, &a.Subject, &a.Name, &a.Email, &hash, &a.CreatedAt, &a.LastLogin)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, ErrWrongPassword
	case err != nil:
		return nil, fmt.Errorf("lookup local admin: %w", err)
	}
	if !hash.Valid || !verifyPassword(hash.String, password) {
		return nil, ErrWrongPassword
	}
	now := time.Now().Unix()
	if _, err := s.db.Exec(`UPDATE admins SET last_login = ? WHERE id = ?`, now, id); err != nil {
		return nil, fmt.Errorf("update last login: %w", err)
	}
	a.LastLogin = now
	return &a, nil
}

// ChangeLocalPassword verifies a local admin's current password and replaces it
// with newPassword. It returns ErrWrongPassword when oldPassword is incorrect,
// so the change endpoint can only be driven by someone who already knows the
// current secret.
func (s *Store) ChangeLocalPassword(adminID, oldPassword, newPassword string) error {
	var hash sql.NullString
	err := s.db.QueryRow(`SELECT password_hash FROM admins WHERE id = ? AND provider = ?`,
		adminID, LocalProvider).Scan(&hash)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrWrongPassword
	case err != nil:
		return fmt.Errorf("lookup local admin: %w", err)
	}
	if !hash.Valid || !verifyPassword(hash.String, oldPassword) {
		return ErrWrongPassword
	}
	next, err := hashPassword(newPassword)
	if err != nil {
		return err
	}
	if _, err := s.db.Exec(`UPDATE admins SET password_hash = ? WHERE id = ?`, next, adminID); err != nil {
		return fmt.Errorf("change password: %w", err)
	}
	return nil
}

// ErrAdminExists is returned by CreateLocalAdmin when the username is taken.
var ErrAdminExists = errors.New("admin already exists")

// CreateLocalAdmin adds a new built-in username/password admin. Unlike
// SeedDefaultAdmin it is not idempotent: a duplicate username is an error, so
// the console can report it back to the operator.
func (s *Store) CreateLocalAdmin(username, password string) error {
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username must not be empty")
	}
	if password == "" {
		return errors.New("password must not be empty")
	}
	id := LocalProvider + ":" + username
	var exists int
	switch err := s.db.QueryRow(`SELECT 1 FROM admins WHERE id = ?`, id).Scan(&exists); {
	case err == nil:
		return ErrAdminExists
	case !errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("create local admin lookup: %w", err)
	}
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	_, err = s.db.Exec(`
		INSERT INTO admins(id, provider, subject, name, email, password_hash, created_at, last_login)
		VALUES(?,?,?,?,?,?,?,?)`,
		id, LocalProvider, username, username, "", hash, now, 0)
	if err != nil {
		return fmt.Errorf("create local admin: %w", err)
	}
	return nil
}

// ListAdmins returns every admin (local + SSO), ordered by provider then
// subject, for the access-control console page.
func (s *Store) ListAdmins() ([]Admin, error) {
	rows, err := s.db.Query(`
		SELECT id, provider, subject, name, email, created_at, last_login
		FROM admins ORDER BY provider, subject`)
	if err != nil {
		return nil, fmt.Errorf("list admins: %w", err)
	}
	defer rows.Close()
	var out []Admin
	for rows.Next() {
		var a Admin
		if err := rows.Scan(&a.ID, &a.Provider, &a.Subject, &a.Name, &a.Email, &a.CreatedAt, &a.LastLogin); err != nil {
			return nil, fmt.Errorf("scan admin: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteAdmin removes an admin and all of its sessions (an immediate logout).
// It returns an error when no such admin exists.
func (s *Store) DeleteAdmin(id string) error {
	if _, err := s.db.Exec(`DELETE FROM sessions WHERE admin_id = ?`, id); err != nil {
		return fmt.Errorf("delete admin sessions: %w", err)
	}
	res, err := s.db.Exec(`DELETE FROM admins WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete admin: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("admin %q not found", id)
	}
	return nil
}

// CreateSession issues a new random session token for an admin, valid for ttl.
func (s *Store) CreateSession(adminID string, ttl time.Duration) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("session id: %w", err)
	}
	id := hex.EncodeToString(raw)
	now := time.Now()
	_, err := s.db.Exec(`INSERT INTO sessions(id, admin_id, created_at, expires_at) VALUES(?,?,?,?)`,
		id, adminID, now.Unix(), now.Add(ttl).Unix())
	if err != nil {
		return "", fmt.Errorf("create session: %w", err)
	}
	return id, nil
}

// randomToken returns a cryptographically-random 256-bit value as hex, used for
// session IDs and OAuth CSRF state.
func randomToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// LookupSession returns the admin for a valid, unexpired session token. ok is
// false when the token is unknown or expired.
func (s *Store) LookupSession(sessionID string) (admin *Admin, ok bool, err error) {
	row := s.db.QueryRow(`
		SELECT a.id, a.provider, a.subject, a.name, a.email, a.created_at, a.last_login
		FROM sessions s JOIN admins a ON a.id = s.admin_id
		WHERE s.id = ? AND s.expires_at > ?`, sessionID, time.Now().Unix())
	var a Admin
	switch err := row.Scan(&a.ID, &a.Provider, &a.Subject, &a.Name, &a.Email, &a.CreatedAt, &a.LastLogin); err {
	case nil:
		return &a, true, nil
	case sql.ErrNoRows:
		return nil, false, nil
	default:
		return nil, false, fmt.Errorf("lookup session: %w", err)
	}
}

// DeleteSession removes a session (logout).
func (s *Store) DeleteSession(sessionID string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE id = ?`, sessionID)
	return err
}

// PurgeExpiredSessions deletes sessions past their expiry; called periodically.
func (s *Store) PurgeExpiredSessions() (int64, error) {
	res, err := s.db.Exec(`DELETE FROM sessions WHERE expires_at <= ?`, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// hashToken returns the hex SHA-256 of an enrollment token, so raw client
// tokens are never stored at rest.
func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// EnrollClient registers a new endpoint and returns its assigned id and a
// freshly-minted secret token (returned once, only its hash is stored). The
// server hands both back to the client, which persists them for later
// heartbeat/pull calls.
func (s *Store) EnrollClient(hostname, platform, version string) (id, token string, err error) {
	id, err = randomToken()
	if err != nil {
		return "", "", fmt.Errorf("client id: %w", err)
	}
	token, err = randomToken()
	if err != nil {
		return "", "", fmt.Errorf("client token: %w", err)
	}
	now := time.Now().Unix()
	_, err = s.db.Exec(`
		INSERT INTO clients(id, token_hash, hostname, platform, version, policy_id, last_seen, created_at)
		VALUES(?,?,?,?,?,?,?,?)`,
		id, hashToken(token), hostname, platform, version, "", now, now)
	if err != nil {
		return "", "", fmt.Errorf("enroll client: %w", err)
	}
	return id, token, nil
}

// VerifyClient reports whether token matches the stored hash for client id,
// using a constant-time comparison. ok is false for an unknown client.
func (s *Store) VerifyClient(id, token string) (ok bool, err error) {
	var stored string
	switch err := s.db.QueryRow(`SELECT token_hash FROM clients WHERE id = ?`, id).Scan(&stored); err {
	case nil:
		return subtle.ConstantTimeCompare([]byte(stored), []byte(hashToken(token))) == 1, nil
	case sql.ErrNoRows:
		return false, nil
	default:
		return false, fmt.Errorf("verify client: %w", err)
	}
}

// Heartbeat records a liveness ping from a client, updating its last-seen time
// and reported version.
func (s *Store) Heartbeat(id, version string) error {
	_, err := s.db.Exec(`UPDATE clients SET last_seen = ?, version = ? WHERE id = ?`,
		time.Now().Unix(), version, id)
	if err != nil {
		return fmt.Errorf("heartbeat: %w", err)
	}
	return nil
}

// ClientConfig returns the config JSON and version of the policy assigned to a
// client. ok is false when the client has no policy assigned (or was deleted),
// in which case there is nothing to pull.
func (s *Store) ClientConfig(id string) (configJSON string, version int64, ok bool, err error) {
	var policyID string
	switch err := s.db.QueryRow(`SELECT policy_id FROM clients WHERE id = ?`, id).Scan(&policyID); err {
	case nil:
	case sql.ErrNoRows:
		return "", 0, false, nil
	default:
		return "", 0, false, fmt.Errorf("client policy: %w", err)
	}
	if policyID == "" {
		return "", 0, false, nil
	}
	switch err := s.db.QueryRow(`SELECT config_json, version FROM policies WHERE id = ?`, policyID).
		Scan(&configJSON, &version); err {
	case nil:
		return configJSON, version, true, nil
	case sql.ErrNoRows:
		return "", 0, false, nil
	default:
		return "", 0, false, fmt.Errorf("load policy: %w", err)
	}
}

// ListClients returns all enrolled clients, most-recently-seen first. Used by
// the console.
func (s *Store) ListClients() ([]Client, error) {
	rows, err := s.db.Query(`
		SELECT id, hostname, platform, version, policy_id, last_seen, created_at
		FROM clients ORDER BY last_seen DESC`)
	if err != nil {
		return nil, fmt.Errorf("list clients: %w", err)
	}
	defer rows.Close()
	var out []Client
	for rows.Next() {
		var c Client
		if err := rows.Scan(&c.ID, &c.Hostname, &c.Platform, &c.Version, &c.PolicyID, &c.LastSeen, &c.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan client: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CreatePolicy stores a named client configuration at version 1 and returns its
// id.
func (s *Store) CreatePolicy(name, configJSON string) (id string, err error) {
	id, err = randomToken()
	if err != nil {
		return "", fmt.Errorf("policy id: %w", err)
	}
	now := time.Now().Unix()
	_, err = s.db.Exec(`INSERT INTO policies(id, name, config_json, version, updated_at) VALUES(?,?,?,?,?)`,
		id, name, configJSON, 1, now)
	if err != nil {
		return "", fmt.Errorf("create policy: %w", err)
	}
	return id, nil
}

// UpdatePolicy replaces a policy's config and bumps its version so assigned
// clients detect the change on their next heartbeat.
func (s *Store) UpdatePolicy(id, configJSON string) error {
	res, err := s.db.Exec(`UPDATE policies SET config_json = ?, version = version + 1, updated_at = ? WHERE id = ?`,
		configJSON, time.Now().Unix(), id)
	if err != nil {
		return fmt.Errorf("update policy: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("policy %q not found", id)
	}
	return nil
}

// ListPolicies returns all policies, newest-updated first.
func (s *Store) ListPolicies() ([]Policy, error) {
	rows, err := s.db.Query(`SELECT id, name, config_json, version, updated_at FROM policies ORDER BY updated_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list policies: %w", err)
	}
	defer rows.Close()
	var out []Policy
	for rows.Next() {
		var p Policy
		if err := rows.Scan(&p.ID, &p.Name, &p.ConfigJSON, &p.Version, &p.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan policy: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// AssignPolicy binds a client to a policy so its next pull delivers that config.
func (s *Store) AssignPolicy(clientID, policyID string) error {
	res, err := s.db.Exec(`UPDATE clients SET policy_id = ? WHERE id = ?`, policyID, clientID)
	if err != nil {
		return fmt.Errorf("assign policy: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("client %q not found", clientID)
	}
	return nil
}

// PolicyByID returns a single policy. ok is false when no such policy exists.
func (s *Store) PolicyByID(id string) (p Policy, ok bool, err error) {
	switch err := s.db.QueryRow(`SELECT id, name, config_json, version, updated_at FROM policies WHERE id = ?`, id).
		Scan(&p.ID, &p.Name, &p.ConfigJSON, &p.Version, &p.UpdatedAt); err {
	case nil:
		return p, true, nil
	case sql.ErrNoRows:
		return Policy{}, false, nil
	default:
		return Policy{}, false, fmt.Errorf("policy by id: %w", err)
	}
}

// Event is a recorded client-lifecycle occurrence (enrollment, config served,
// etc.), surfaced in the console's activity view.
type Event struct {
	ID       int64
	ClientID string
	Event    string
	Detail   string
	At       int64
}

// LogEvent records a client-lifecycle event. Failures are returned so callers
// can log them, but they are non-fatal to the request being served.
func (s *Store) LogEvent(clientID, event, detail string) error {
	_, err := s.db.Exec(`INSERT INTO client_events(client_id, event, detail, at) VALUES(?,?,?,?)`,
		clientID, event, detail, time.Now().Unix())
	if err != nil {
		return fmt.Errorf("log event: %w", err)
	}
	return nil
}

// ListEvents returns the most recent client events, newest first, capped at
// limit (a non-positive limit defaults to 100).
func (s *Store) ListEvents(limit int) ([]Event, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id, client_id, event, detail, at FROM client_events ORDER BY at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list events: %w", err)
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.ID, &e.ClientID, &e.Event, &e.Detail, &e.At); err != nil {
			return nil, fmt.Errorf("scan event: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetSetting reads a value from the key/value settings table. The bool reports
// whether the key was present.
func (s *Store) GetSetting(key string) (string, bool, error) {
	var value string
	switch err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&value); {
	case err == nil:
		return value, true, nil
	case errors.Is(err, sql.ErrNoRows):
		return "", false, nil
	default:
		return "", false, fmt.Errorf("get setting %q: %w", key, err)
	}
}

// PutSetting writes (inserting or replacing) a value in the settings table.
func (s *Store) PutSetting(key, value string) error {
	_, err := s.db.Exec(`
		INSERT INTO settings(key, value) VALUES(?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	if err != nil {
		return fmt.Errorf("put setting %q: %w", key, err)
	}
	return nil
}

// SSOAllow is one entry in the SSO email allowlist.
type SSOAllow struct {
	Email     string
	Note      string
	CreatedAt int64
}

// AllowSSOEmail adds (or updates the note on) an email in the SSO allowlist.
// Emails are stored lower-cased so matching is case-insensitive.
func (s *Store) AllowSSOEmail(email, note string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return errors.New("email must not be empty")
	}
	_, err := s.db.Exec(`
		INSERT INTO sso_allow(email, note, created_at) VALUES(?, ?, ?)
		ON CONFLICT(email) DO UPDATE SET note = excluded.note`,
		email, strings.TrimSpace(note), time.Now().Unix())
	if err != nil {
		return fmt.Errorf("allow sso email: %w", err)
	}
	return nil
}

// IsSSOEmailAllowed reports whether an email is on the SSO allowlist. An empty
// email is never allowed (fail-closed).
func (s *Store) IsSSOEmailAllowed(email string) (bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return false, nil
	}
	var one int
	switch err := s.db.QueryRow(`SELECT 1 FROM sso_allow WHERE email = ?`, email).Scan(&one); {
	case err == nil:
		return true, nil
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	default:
		return false, fmt.Errorf("is sso email allowed: %w", err)
	}
}

// ListSSOAllow returns the SSO allowlist ordered by email.
func (s *Store) ListSSOAllow() ([]SSOAllow, error) {
	rows, err := s.db.Query(`SELECT email, note, created_at FROM sso_allow ORDER BY email`)
	if err != nil {
		return nil, fmt.Errorf("list sso allow: %w", err)
	}
	defer rows.Close()
	var out []SSOAllow
	for rows.Next() {
		var a SSOAllow
		if err := rows.Scan(&a.Email, &a.Note, &a.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan sso allow: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// RemoveSSOEmail deletes an email from the allowlist and, in the same step,
// revokes any existing SSO admin (and its sessions) that authenticated with
// that email. Removing access must take effect immediately, not only on the
// user's next login. Local admins are never touched.
func (s *Store) RemoveSSOEmail(email string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return errors.New("email must not be empty")
	}
	// Sessions first (they reference admins), then the admins, then the row.
	if _, err := s.db.Exec(`
		DELETE FROM sessions WHERE admin_id IN (
			SELECT id FROM admins WHERE provider <> ? AND lower(email) = ?
		)`, LocalProvider, email); err != nil {
		return fmt.Errorf("remove sso email sessions: %w", err)
	}
	if _, err := s.db.Exec(`
		DELETE FROM admins WHERE provider <> ? AND lower(email) = ?`,
		LocalProvider, email); err != nil {
		return fmt.Errorf("remove sso email admins: %w", err)
	}
	if _, err := s.db.Exec(`DELETE FROM sso_allow WHERE email = ?`, email); err != nil {
		return fmt.Errorf("remove sso email: %w", err)
	}
	return nil
}
