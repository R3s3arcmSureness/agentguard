// Management server: HTTP console + API lifecycle, session middleware, and the
// health endpoint. SSO login (Phase 2), client enrollment (Phase 3) and the
// full console UI (Phase 4) attach to the mux built here.
package mgmt

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"agentguard/internal/config"
	"agentguard/internal/signing"
)

// sessionCookie is the name of the cookie holding an admin's session token.
const sessionCookie = "agentguard_session"

// ctxKey is an unexported context key type so admin values cannot collide with
// keys set by other packages.
type ctxKey int

const adminCtxKey ctxKey = 0

// Server is the assembled management plane: an HTTP server, its SQLite store,
// and the resolved session lifetime.
type Server struct {
	store *Store
	http  *http.Server
	ttl   time.Duration
	// signer signs configs pushed to clients. nil when server.signing_key is
	// unset, in which case pushed configs carry an empty signature.
	signer ed25519.PrivateKey

	// mu guards the fields an admin can change at runtime from the console:
	// the SSO provider config, the console BaseURL, and the derived provider
	// set. Every other cfg field is set once in New and treated as read-only.
	mu        sync.RWMutex
	cfg       config.ServerConfig
	providers map[string]ssoProvider
}

// ssoSettingsKey is the settings-table key under which runtime SSO config
// (providers + console base URL) is persisted as JSON.
const ssoSettingsKey = "sso"

// persistedSSO is the JSON shape stored under ssoSettingsKey so runtime SSO
// edits survive a restart.
type persistedSSO struct {
	SSO     config.SSOConfig `json:"sso"`
	BaseURL string           `json:"base_url"`
}

// New builds a management Server from config and a data directory (used for the
// default SQLite path when server.db_path is unset).
func New(cfg config.ServerConfig, dataDir string) (*Server, error) {
	dbPath := cfg.DBPath
	if dbPath == "" {
		dbPath = filepath.Join(dataDir, "server.db")
	}
	store, err := OpenStore(dbPath)
	if err != nil {
		return nil, err
	}
	ttl := time.Duration(cfg.SessionTTLHours) * time.Hour
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	s := &Server{cfg: cfg, store: store, ttl: ttl, providers: buildProviders(cfg.SSO)}

	// Runtime SSO settings saved from the console override the file config, so
	// an admin's changes survive a restart.
	if blob, ok, err := store.GetSetting(ssoSettingsKey); err != nil {
		store.Close()
		return nil, fmt.Errorf("load sso settings: %w", err)
	} else if ok {
		var ps persistedSSO
		if err := json.Unmarshal([]byte(blob), &ps); err != nil {
			store.Close()
			return nil, fmt.Errorf("parse sso settings: %w", err)
		}
		s.cfg.SSO = ps.SSO
		s.cfg.BaseURL = ps.BaseURL
		s.providers = buildProviders(ps.SSO)
	}

	// Load the config-signing key up front so a misconfigured path fails fast
	// rather than at first client pull.
	if cfg.SigningKey != "" {
		raw, err := os.ReadFile(cfg.SigningKey)
		if err != nil {
			store.Close()
			return nil, fmt.Errorf("read signing key %q: %w", cfg.SigningKey, err)
		}
		priv, err := signing.ParsePrivateKey(string(raw))
		if err != nil {
			store.Close()
			return nil, fmt.Errorf("signing key %q: %w", cfg.SigningKey, err)
		}
		s.signer = priv
	}

	// Seed the built-in admin so an operator can sign in before any SSO provider
	// is configured. Idempotent: skipped once the account exists.
	if cfg.LocalAuth.Enabled {
		user := cfg.LocalAuth.DefaultUsername
		if user == "" {
			user = "admin"
		}
		pass := cfg.LocalAuth.DefaultPassword
		if pass == "" {
			pass = "admin"
		}
		created, err := store.SeedDefaultAdmin(user, pass)
		if err != nil {
			store.Close()
			return nil, fmt.Errorf("seed default admin: %w", err)
		}
		if created {
			log.Printf("agentguard: WARNING: seeded default admin %q with password %q — change password immediately after first login", user, pass)
		} else if pass == "admin" {
			log.Printf("agentguard: WARNING: default admin %q still has the factory password — change it immediately", user)
		}
	}

	mux := http.NewServeMux()
	// Public endpoints.
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.HandleFunc("/login", s.handleLogin)
	mux.HandleFunc("/logout", s.handleLogout)
	// SSO authorization-code endpoints (public: they establish the session).
	mux.HandleFunc("/auth/{provider}/start", s.handleAuthStart)
	mux.HandleFunc("/auth/{provider}/callback", s.handleAuthCallback)
	// Client control API (client-token authenticated, not admin sessions).
	mux.HandleFunc("/api/v1/enroll", s.handleEnroll)
	mux.HandleFunc("/api/v1/heartbeat", s.handleHeartbeat)
	mux.HandleFunc("/api/v1/config", s.handleClientConfig)
	// Protected console (session-authenticated). Specific patterns take
	// precedence over the "/" catch-all, which serves the dashboard.
	mux.Handle("/clients", s.requireAdmin(http.HandlerFunc(s.handleClients)))
	mux.Handle("/clients/assign", s.requireAdmin(http.HandlerFunc(s.handleAssignPolicy)))
	mux.Handle("/policies", s.requireAdmin(http.HandlerFunc(s.handlePolicies)))
	mux.Handle("/policies/create", s.requireAdmin(http.HandlerFunc(s.handleCreatePolicy)))
	mux.Handle("/policies/edit", s.requireAdmin(http.HandlerFunc(s.handleEditPolicy)))
	mux.Handle("/policies/update", s.requireAdmin(http.HandlerFunc(s.handleUpdatePolicy)))
	mux.Handle("/password", s.requireAdmin(http.HandlerFunc(s.handlePassword)))
	mux.Handle("/settings", s.requireAdmin(http.HandlerFunc(s.handleSettings)))
	mux.Handle("/admins", s.requireAdmin(http.HandlerFunc(s.handleAdmins)))
	mux.Handle("/admins/create", s.requireAdmin(http.HandlerFunc(s.handleCreateAdmin)))
	mux.Handle("/admins/delete", s.requireAdmin(http.HandlerFunc(s.handleDeleteAdmin)))
	mux.Handle("/access", s.requireAdmin(http.HandlerFunc(s.handleAccess)))
	mux.Handle("/access/allow", s.requireAdmin(http.HandlerFunc(s.handleAllowEmail)))
	mux.Handle("/access/remove", s.requireAdmin(http.HandlerFunc(s.handleRemoveEmail)))
	mux.Handle("/", s.requireAdmin(http.HandlerFunc(s.handleDashboard)))

	s.http = &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 15 * time.Second,
	}
	return s, nil
}

// Handler returns the server's HTTP handler (its route mux). Exposed for tests
// that drive the console/API through httptest without binding a socket.
func (s *Server) Handler() http.Handler { return s.http.Handler }

// Store returns the server's persistence layer, for tests and administrative
// setup (seeding policies, inspecting clients).
func (s *Server) Store() *Store { return s.store }

// Run starts the server and a periodic expired-session sweep, blocking until
// ctx is cancelled, then shuts down gracefully.
func (s *Server) Run(ctx context.Context) error {
	defer s.store.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.purgeLoop(ctx)
	}()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("agentguard: management console listening on %s", s.cfg.ListenAddr)
		if err := s.http.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		runErr = s.http.Shutdown(shutdownCtx)
	case err := <-errCh:
		runErr = err
	}

	wg.Wait()
	return runErr
}

// purgeLoop periodically deletes expired sessions so the table cannot grow
// without bound. A failure is logged but never stops the loop.
func (s *Server) purgeLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.store.PurgeExpiredSessions(); err != nil {
				log.Printf("agentguard: purge sessions failed: %v", err)
			}
		}
	}
}

// requireAdmin wraps a handler so only requests carrying a valid session cookie
// reach it; others are redirected to the login page. The resolved admin is
// stored on the request context for the wrapped handler.
func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		admin, ok := s.currentAdmin(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		ctx := context.WithValue(r.Context(), adminCtxKey, admin)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// currentAdmin resolves the admin for the request's session cookie, if any.
func (s *Server) currentAdmin(r *http.Request) (*Admin, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil, false
	}
	admin, ok, err := s.store.LookupSession(c.Value)
	if err != nil || !ok {
		return nil, false
	}
	return admin, true
}

// adminFromContext retrieves the admin attached by requireAdmin.
func adminFromContext(ctx context.Context) (*Admin, bool) {
	a, ok := ctx.Value(adminCtxKey).(*Admin)
	return a, ok
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, "ok")
}

// handleLogin renders the sign-in page (GET) and authenticates the built-in
// username/password admin (POST). Each enabled SSO provider is offered as a
// redirect link; local login is offered whenever server.local_auth is enabled.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.currentAdmin(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		s.handleLocalLogin(w, r)
		return
	}
	s.renderLogin(w, http.StatusOK, "")
}

// loginProvider is one SSO option offered on the login page.
type loginProvider struct {
	Key   string
	Label string
}

// loginTmpl is the standalone (chrome-free) sign-in page.
var loginTmpl = template.Must(template.New("login").Parse(loginHTML))

// renderLogin writes the login page with the given HTTP status. A non-empty
// errMsg is shown as a banner above the form. Rendering is buffered so a
// template error cannot leave a half-written, wrong-status response.
func (s *Server) renderLogin(w http.ResponseWriter, status int, errMsg string) {
	sso, _ := s.ssoSnapshot()
	var provs []loginProvider
	if sso.Feishu.Enabled {
		provs = append(provs, loginProvider{"feishu", "飞书 SSO"})
	}
	if sso.DingTalk.Enabled {
		provs = append(provs, loginProvider{"dingtalk", "钉钉 SSO"})
	}
	if sso.Feilian.Enabled {
		provs = append(provs, loginProvider{"feilian", "飞连 SSO"})
	}
	data := struct {
		Err          string
		LocalEnabled bool
		Providers    []loginProvider
	}{errMsg, s.cfg.LocalAuth.Enabled, provs}

	var buf bytes.Buffer
	if err := loginTmpl.ExecuteTemplate(&buf, "login", data); err != nil {
		log.Printf("agentguard: render login: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if status != 0 {
		w.WriteHeader(status)
	}
	_, _ = buf.WriteTo(w)
}

// handleLocalLogin authenticates a username/password submission and, on success,
// issues a session cookie and redirects to the dashboard.
func (s *Server) handleLocalLogin(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.LocalAuth.Enabled {
		http.Error(w, "local login disabled", http.StatusNotFound)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	admin, err := s.store.VerifyLocalAdmin(username, password)
	if err != nil {
		if !errors.Is(err, ErrWrongPassword) {
			log.Printf("agentguard: local login (%q) failed: %v", username, err)
		}
		s.renderLogin(w, http.StatusUnauthorized, "用户名或密码错误。")
		return
	}
	if err := s.issueSession(w, admin); err != nil {
		log.Printf("agentguard: issue session (local %q) failed: %v", username, err)
		s.renderLogin(w, http.StatusInternalServerError, "无法创建登录会话，请稍后再试。")
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// handleLogout clears the session and returns to the login page.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		_ = s.store.DeleteSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// issueSession creates a session for admin and sets the session cookie. Secure
// is derived from whether the console base URL is HTTPS.
func (s *Server) issueSession(w http.ResponseWriter, admin *Admin) error {
	id, err := s.store.CreateSession(admin.ID, s.ttl)
	if err != nil {
		return err
	}
	_, baseURL := s.ssoSnapshot()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   strings.HasPrefix(baseURL, "https://"),
		MaxAge:   int(s.ttl.Seconds()),
	})
	return nil
}

// ssoSnapshot returns the current SSO config and console base URL under the
// read lock, so concurrent runtime edits (via applySSO) are observed
// atomically.
func (s *Server) ssoSnapshot() (config.SSOConfig, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.SSO, s.cfg.BaseURL
}

// providerFor returns the SSO provider registered for key, if enabled, under
// the read lock.
func (s *Server) providerFor(key string) (ssoProvider, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.providers[key]
	return p, ok
}

// applySSO validates, persists, and atomically swaps in a new SSO config +
// console base URL. Order matters: validate first, persist second (so a restart
// sees it), then swap the in-memory state under the write lock.
func (s *Server) applySSO(sso config.SSOConfig, baseURL string) error {
	if err := validateSSO(sso); err != nil {
		return err
	}
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	blob, err := json.Marshal(persistedSSO{SSO: sso, BaseURL: baseURL})
	if err != nil {
		return fmt.Errorf("marshal sso settings: %w", err)
	}
	if err := s.store.PutSetting(ssoSettingsKey, string(blob)); err != nil {
		return err
	}
	providers := buildProviders(sso)
	s.mu.Lock()
	s.cfg.SSO = sso
	s.cfg.BaseURL = baseURL
	s.providers = providers
	s.mu.Unlock()
	return nil
}

// validateSSO checks a runtime SSO config the same way config.Validate does for
// the file config: every enabled provider needs credentials, and Feilian (a
// generic OIDC provider with no built-in endpoints) also needs its URLs.
func validateSSO(sso config.SSOConfig) error {
	for name, p := range map[string]config.OAuthProvider{
		"feishu": sso.Feishu, "dingtalk": sso.DingTalk, "feilian": sso.Feilian,
	} {
		if p.Enabled && (p.ClientID == "" || p.ClientSecret == "") {
			return fmt.Errorf("%s：启用后必须填写 client_id 和 client_secret", name)
		}
	}
	if sso.Feilian.Enabled &&
		(sso.Feilian.AuthURL == "" || sso.Feilian.TokenURL == "" || sso.Feilian.UserInfoURL == "") {
		return errors.New("飞连(Feilian)：启用后必须填写 auth_url、token_url 和 userinfo_url")
	}
	return nil
}

// loginHTML is the card-style sign-in page. It shares the GitHub-ish palette
// used by the console layout but stands alone (no nav chrome).
const loginHTML = `
{{define "login"}}<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AgentGuard 登录</title>
<style>
 *{box-sizing:border-box}
 body{font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:0;color:#1b1f24;
   background:linear-gradient(160deg,#1b2733,#24292f);min-height:100vh;display:flex;align-items:center;justify-content:center}
 .box{width:360px;max-width:calc(100vw - 32px)}
 .brand{text-align:center;color:#fff;margin-bottom:20px}
 .brand h1{font-size:22px;margin:0 0 4px}
 .brand p{margin:0;color:#9aa5b1;font-size:13px}
 .card{background:#fff;border:1px solid #d0d7de;border-radius:10px;padding:24px;box-shadow:0 8px 24px rgba(0,0,0,.24)}
 .card h2{font-size:15px;margin:0 0 14px;color:#24292f}
 label{display:block;font-size:13px;color:#57606a;margin:0 0 4px}
 input[type=text],input[type=password]{width:100%;padding:8px 10px;border:1px solid #d0d7de;border-radius:6px;font:inherit;margin-bottom:14px}
 input:focus{outline:none;border-color:#2da44e;box-shadow:0 0 0 3px rgba(45,164,78,.25)}
 button{width:100%;padding:9px 12px;border:1px solid rgba(27,31,36,.15);border-radius:6px;background:#2da44e;color:#fff;font:inherit;font-weight:600;cursor:pointer}
 button:hover{background:#2c974b}
 .err{background:#ffebe9;border:1px solid rgba(207,34,46,.4);color:#cf222e;padding:8px 12px;border-radius:6px;margin-bottom:16px;font-size:13px}
 .sep{display:flex;align-items:center;gap:10px;color:#8c959f;font-size:12px;margin:18px 0}
 .sep::before,.sep::after{content:"";flex:1;height:1px;background:#d8dee4}
 .sso a{display:block;text-align:center;text-decoration:none;padding:9px 12px;border:1px solid #d0d7de;border-radius:6px;color:#24292f;background:#f6f8fa;margin-bottom:8px}
 .sso a:hover{background:#eef1f4}
 .muted{color:#8c959f;font-size:12px;text-align:center;margin:8px 0 0}
</style></head><body>
<div class="box">
 <div class="brand"><h1>AgentGuard</h1><p>管理控制台</p></div>
 <div class="card">
  {{if .Err}}<div class="err">{{.Err}}</div>{{end}}
  {{if .LocalEnabled}}
  <h2>账号登录</h2>
  <form method="post" action="/login">
   <label for="u">用户名</label>
   <input id="u" type="text" name="username" autofocus autocomplete="username">
   <label for="p">密码</label>
   <input id="p" type="password" name="password" autocomplete="current-password">
   <button type="submit">登录</button>
  </form>
  {{end}}
  {{if .Providers}}
   {{if .LocalEnabled}}<div class="sep">或使用企业身份登录</div>{{else}}<h2>企业身份登录</h2>{{end}}
   <div class="sso">
   {{range .Providers}}<a href="/auth/{{.Key}}/start">使用 {{.Label}} 登录</a>{{end}}
   </div>
  {{else if not .LocalEnabled}}
   <p class="muted">尚未配置任何登录方式，请在配置中启用本地账号或 SSO。</p>
  {{end}}
 </div>
</div>
</body></html>{{end}}`
