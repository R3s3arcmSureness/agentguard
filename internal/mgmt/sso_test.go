package mgmt

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"agentguard/internal/config"
)

// newTestServer builds a Server with the given SSO config against a temp DB and
// a fixed HTTPS-less base URL, routing requests through its real mux.
func newTestServer(t *testing.T, sso config.SSOConfig) *Server {
	t.Helper()
	cfg := config.ServerConfig{
		Enabled:    true,
		ListenAddr: "127.0.0.1:0",
		BaseURL:    "http://console.example",
		DBPath:     t.TempDir() + "/server.db",
		SSO:        sso,
	}
	s, err := New(cfg, t.TempDir())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { s.store.Close() })
	return s
}

func TestAuthCodeURLParams(t *testing.T) {
	f := newFeilianProvider(config.OAuthProvider{ClientID: "cid", AuthURL: "https://idp.example/authorize"})
	u, err := url.Parse(f.authCodeURL("st8", "http://console.example/auth/feilian/callback"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	q := u.Query()
	if q.Get("client_id") != "cid" || q.Get("state") != "st8" || q.Get("response_type") != "code" {
		t.Fatalf("unexpected authorize params: %v", q)
	}
	if q.Get("redirect_uri") != "http://console.example/auth/feilian/callback" {
		t.Fatalf("redirect_uri = %q", q.Get("redirect_uri"))
	}
}

func TestFeilianLoginFlow(t *testing.T) {
	// Mock Feilian OIDC endpoints.
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if err := r.ParseForm(); err != nil {
				t.Errorf("token parse form: %v", err)
			}
			if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code") != "the-code" {
				t.Errorf("unexpected token form: %v", r.Form)
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"access_token":"at-1","token_type":"Bearer"}`))
		case "/userinfo":
			if got := r.Header.Get("Authorization"); got != "Bearer at-1" {
				t.Errorf("userinfo auth header = %q", got)
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"sub":"user-1","name":"Carol","email":"carol@example.com"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	s := newTestServer(t, config.SSOConfig{Feilian: config.OAuthProvider{
		Enabled:      true,
		ClientID:     "cid",
		ClientSecret: "secret",
		AuthURL:      idp.URL + "/authorize",
		TokenURL:     idp.URL + "/token",
		UserInfoURL:  idp.URL + "/userinfo",
	}})

	// Authorization is fail-closed: the SSO user must be on the email allowlist
	// or the callback is rejected with 400 before any session is issued.
	if err := s.store.AllowSSOEmail("carol@example.com", "test fixture"); err != nil {
		t.Fatalf("AllowSSOEmail: %v", err)
	}

	// 1) Start: expect a redirect to the IdP and a state cookie.
	startRec := httptest.NewRecorder()
	s.http.Handler.ServeHTTP(startRec, httptest.NewRequest(http.MethodGet, "/auth/feilian/start", nil))
	if startRec.Code != http.StatusSeeOther {
		t.Fatalf("start status = %d, want 303", startRec.Code)
	}
	loc, _ := url.Parse(startRec.Header().Get("Location"))
	state := loc.Query().Get("state")
	if state == "" {
		t.Fatal("no state in authorize redirect")
	}
	var stateCookie *http.Cookie
	for _, c := range startRec.Result().Cookies() {
		if c.Name == oauthStateCookie {
			stateCookie = c
		}
	}
	if stateCookie == nil {
		t.Fatal("no state cookie set")
	}

	// 2) Callback: present the matching state + cookie, expect a session.
	cbReq := httptest.NewRequest(http.MethodGet, "/auth/feilian/callback?code=the-code&state="+state, nil)
	cbReq.AddCookie(stateCookie)
	cbRec := httptest.NewRecorder()
	s.http.Handler.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusSeeOther || cbRec.Header().Get("Location") != "/" {
		t.Fatalf("callback status=%d loc=%q, want 303 -> /", cbRec.Code, cbRec.Header().Get("Location"))
	}
	var sessCookie *http.Cookie
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == sessionCookie && c.Value != "" {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatal("no session cookie issued after callback")
	}

	// The session must resolve to the admin the IdP described.
	admin, ok, err := s.store.LookupSession(sessCookie.Value)
	if err != nil || !ok {
		t.Fatalf("LookupSession after login: ok=%v err=%v", ok, err)
	}
	if admin.ID != "feilian:user-1" || admin.Name != "Carol" || admin.Email != "carol@example.com" {
		t.Fatalf("unexpected admin: %+v", admin)
	}
}

// TestCallbackRejectsUnlistedEmail verifies the fail-closed authorization gate:
// an authenticated SSO user whose email is not on the allowlist is refused, and
// no session or admin record is created for them.
func TestCallbackRejectsUnlistedEmail(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"access_token":"at-1","token_type":"Bearer"}`))
		case "/userinfo":
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"sub":"user-9","name":"Mallory","email":"mallory@example.com"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	s := newTestServer(t, config.SSOConfig{Feilian: config.OAuthProvider{
		Enabled: true, ClientID: "cid", ClientSecret: "secret",
		AuthURL: idp.URL + "/authorize", TokenURL: idp.URL + "/token", UserInfoURL: idp.URL + "/userinfo",
	}})
	// Note: allowlist is intentionally left empty.

	startRec := httptest.NewRecorder()
	s.http.Handler.ServeHTTP(startRec, httptest.NewRequest(http.MethodGet, "/auth/feilian/start", nil))
	loc, _ := url.Parse(startRec.Header().Get("Location"))
	state := loc.Query().Get("state")
	var stateCookie *http.Cookie
	for _, c := range startRec.Result().Cookies() {
		if c.Name == oauthStateCookie {
			stateCookie = c
		}
	}

	cbReq := httptest.NewRequest(http.MethodGet, "/auth/feilian/callback?code=the-code&state="+state, nil)
	cbReq.AddCookie(stateCookie)
	cbRec := httptest.NewRecorder()
	s.http.Handler.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusBadRequest {
		t.Fatalf("callback status = %d, want 400 for unlisted email", cbRec.Code)
	}
	if !strings.Contains(cbRec.Body.String(), "访问被拒绝") {
		t.Fatalf("expected access-denied page, got: %s", cbRec.Body.String())
	}
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == sessionCookie && c.Value != "" {
			t.Fatal("session cookie issued for unlisted email")
		}
	}
	admins, err := s.store.ListAdmins()
	if err != nil {
		t.Fatalf("ListAdmins: %v", err)
	}
	for _, a := range admins {
		if a.Provider == "feilian" {
			t.Fatalf("unlisted SSO user was persisted as admin: %+v", a)
		}
	}
}

func TestCallbackRejectsStateMismatch(t *testing.T) {
	s := newTestServer(t, config.SSOConfig{Feilian: config.OAuthProvider{
		Enabled: true, ClientID: "cid", ClientSecret: "secret",
		AuthURL: "https://idp/authorize", TokenURL: "https://idp/token", UserInfoURL: "https://idp/userinfo",
	}})
	req := httptest.NewRequest(http.MethodGet, "/auth/feilian/callback?code=x&state=attacker", nil)
	req.AddCookie(&http.Cookie{Name: oauthStateCookie, Value: "feilian:legit"})
	rec := httptest.NewRecorder()
	s.http.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "登录校验失败") {
		t.Fatalf("expected state-mismatch error page, got: %s", rec.Body.String())
	}
}

func TestDisabledProviderNotRouted(t *testing.T) {
	s := newTestServer(t, config.SSOConfig{}) // nothing enabled
	rec := httptest.NewRecorder()
	s.http.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/feishu/start", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 for disabled provider", rec.Code)
	}
}
