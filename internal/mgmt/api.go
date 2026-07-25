// Client control API (Phase 3): the unauthenticated-by-session, client-token
// authenticated endpoints an enrolled endpoint daemon calls home to. All three
// speak JSON and are deliberately separate from the admin console: clients
// authenticate with a per-client bearer token, never an admin session.
package mgmt

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"agentguard/internal/signing"
)

// maxAPIBody bounds a client request body so a hostile client cannot exhaust
// memory. Enrollment/heartbeat payloads are tiny.
const maxAPIBody = 64 << 10 // 64 KiB

// maxFieldLen caps a free-text client-reported field (hostname, platform,
// version) before it is persisted, logged, and rendered in the console. The
// body limit already bounds the whole request, but a single ~64 KiB field would
// still be nonsense to store, so each is trimmed and truncated individually.
const maxFieldLen = 256

// clampField trims surrounding whitespace and truncates s to maxFieldLen bytes,
// normalizing untrusted client-reported metadata before it is stored.
func clampField(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > maxFieldLen {
		s = s[:maxFieldLen]
	}
	return s
}

// enrollRequest is the client's registration payload.
type enrollRequest struct {
	EnrollToken string `json:"enroll_token"`
	Hostname    string `json:"hostname"`
	Platform    string `json:"platform"`
	Version     string `json:"version"`
}

// enrollResponse hands back the assigned identity and secret token (shown once).
type enrollResponse struct {
	ClientID    string `json:"client_id"`
	ClientToken string `json:"client_token"`
}

// heartbeatRequest is a periodic liveness ping.
type heartbeatRequest struct {
	ClientID    string `json:"client_id"`
	ClientToken string `json:"client_token"`
	Version     string `json:"version"`
}

// heartbeatResponse tells the client whether newer config is waiting.
type heartbeatResponse struct {
	PolicyVersion   int64 `json:"policy_version"`
	ConfigAvailable bool  `json:"config_available"`
}

// configResponse is the signed config pull. Signature is a base64 Ed25519
// signature over SHA-256(config_json); empty when the server has no signing key.
type configResponse struct {
	Version   int64  `json:"version"`
	ConfigJSON string `json:"config_json"`
	Signature string `json:"signature"`
}

// handleEnroll registers a new client after verifying the shared enroll token.
func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.cfg.EnrollToken == "" {
		http.Error(w, "enrollment disabled", http.StatusForbidden)
		return
	}
	var req enrollRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.EnrollToken), []byte(s.cfg.EnrollToken)) != 1 {
		http.Error(w, "invalid enroll token", http.StatusUnauthorized)
		return
	}
	hostname, platform, version := clampField(req.Hostname), clampField(req.Platform), clampField(req.Version)
	id, token, err := s.store.EnrollClient(hostname, platform, version)
	if err != nil {
		http.Error(w, "enroll failed", http.StatusInternalServerError)
		return
	}
	_ = s.store.LogEvent(id, "enrolled", hostname+" ("+platform+") v"+version)
	writeJSON(w, enrollResponse{ClientID: id, ClientToken: token})
}

// handleHeartbeat records liveness and reports whether config is waiting.
func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req heartbeatRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	ok, err := s.store.VerifyClient(req.ClientID, req.ClientToken)
	if err != nil {
		http.Error(w, "verify failed", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err := s.store.Heartbeat(req.ClientID, clampField(req.Version)); err != nil {
		http.Error(w, "heartbeat failed", http.StatusInternalServerError)
		return
	}
	_, version, avail, err := s.store.ClientConfig(req.ClientID)
	if err != nil {
		http.Error(w, "policy lookup failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, heartbeatResponse{PolicyVersion: version, ConfigAvailable: avail})
}

// handleClientConfig returns the client's assigned config, signed if a signing
// key is configured. The client authenticates with a bearer token and its id in
// the query string.
func (s *Server) handleClientConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	clientID := r.URL.Query().Get("client_id")
	token := bearerToken(r)
	if clientID == "" || token == "" {
		http.Error(w, "missing credentials", http.StatusUnauthorized)
		return
	}
	ok, err := s.store.VerifyClient(clientID, token)
	if err != nil {
		http.Error(w, "verify failed", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	configJSON, version, avail, err := s.store.ClientConfig(clientID)
	if err != nil {
		http.Error(w, "config lookup failed", http.StatusInternalServerError)
		return
	}
	if !avail {
		http.Error(w, "no config assigned", http.StatusNotFound)
		return
	}
	resp := configResponse{Version: version, ConfigJSON: configJSON}
	if s.signer != nil {
		resp.Signature = signing.Sign(s.signer, []byte(configJSON))
	}
	_ = s.store.LogEvent(clientID, "config.served", fmt.Sprintf("delivered policy version %d", version))
	writeJSON(w, resp)
}

// bearerToken extracts the token from an "Authorization: Bearer <token>" header.
func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(h) > len(prefix) && strings.EqualFold(h[:len(prefix)], prefix) {
		return strings.TrimSpace(h[len(prefix):])
	}
	return ""
}

// decodeJSON reads and unmarshals a bounded request body, writing a 400 on
// failure. It reports whether decoding succeeded. Trailing data after the first
// JSON value is rejected so a body like `{...}{...}` or `{...}garbage` cannot
// slip a second, unvalidated value past the decoder. Unknown fields are
// tolerated on purpose, so a newer client can add request fields without
// breaking against an older server.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAPIBody))
	if err := dec.Decode(v); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return false
	}
	if dec.More() {
		http.Error(w, "bad request", http.StatusBadRequest)
		return false
	}
	return true
}

// writeJSON marshals v as the JSON response body.
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}
