// SSO login (OAuth2 / OIDC authorization-code flow) for the management console.
//
// Three enterprise identity providers are supported, each behind the ssoProvider
// interface so the shared start/callback plumbing does not care about their
// differences:
//   - Feishu (飞书):  app_access_token + non-standard {code,msg,data} envelope.
//   - DingTalk (钉钉): custom JSON token endpoint + x-acs-dingtalk-access-token.
//   - Feilian (飞连):  standard OIDC (form token endpoint + Bearer userinfo).
//
// Everything uses only the standard library: no third-party OAuth SDK. The CSRF
// state is carried in a short-lived HttpOnly cookie and compared on callback.
package mgmt

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"agentguard/internal/config"
)

// oauthStateCookie carries the CSRF state between the start redirect and the
// provider callback. It is short-lived and scoped to the auth paths.
const oauthStateCookie = "agentguard_oauth_state"

// ssoHTTPClient bounds every outbound IdP call so a hung provider endpoint
// cannot wedge a login handler indefinitely.
var ssoHTTPClient = &http.Client{Timeout: 15 * time.Second}

// identity is the normalized result of an SSO login: a provider-stable subject
// plus best-effort display fields.
type identity struct {
	subject string
	name    string
	email   string
}

// ssoProvider is one configured identity provider. authCodeURL builds the
// redirect that starts login; exchange turns the returned code into an identity.
type ssoProvider interface {
	// authCodeURL returns the provider authorize URL to redirect the browser to.
	authCodeURL(state, redirectURI string) string
	// exchange completes the flow: code -> access token -> user identity.
	exchange(ctx context.Context, code, redirectURI string) (identity, error)
}

// buildProviders constructs the enabled providers keyed by URL segment. Only
// providers marked Enabled in config appear, so /auth/<key>/start 404s for the
// rest. Endpoint URLs fall back to built-in defaults where a provider has
// stable public endpoints (Feishu, DingTalk); Feilian requires them in config.
func buildProviders(sso config.SSOConfig) map[string]ssoProvider {
	m := map[string]ssoProvider{}
	if sso.Feishu.Enabled {
		m["feishu"] = newFeishuProvider(sso.Feishu)
	}
	if sso.DingTalk.Enabled {
		m["dingtalk"] = newDingTalkProvider(sso.DingTalk)
	}
	if sso.Feilian.Enabled {
		m["feilian"] = newFeilianProvider(sso.Feilian)
	}
	return m
}

// redirectURI derives the provider callback URL for key. It prefers the
// configured BaseURL (needed when the console sits behind a TLS-terminating
// proxy) and otherwise reconstructs the origin from the incoming request.
func (s *Server) redirectURI(r *http.Request, key string) string {
	_, baseURL := s.ssoSnapshot()
	base := strings.TrimRight(baseURL, "/")
	if base == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		base = scheme + "://" + r.Host
	}
	return base + "/auth/" + key + "/callback"
}

// handleAuthStart begins an SSO login: it mints a CSRF state, stores it in a
// cookie, and redirects to the provider's authorize endpoint.
func (s *Server) handleAuthStart(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("provider")
	prov, ok := s.providerFor(key)
	if !ok {
		http.Error(w, "unknown or disabled SSO provider", http.StatusNotFound)
		return
	}
	state, err := randomToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oauthStateCookie,
		Value:    key + ":" + state,
		Path:     "/auth/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.secureCookies(),
		MaxAge:   600,
	})
	http.Redirect(w, r, prov.authCodeURL(state, s.redirectURI(r, key)), http.StatusSeeOther)
}

// handleAuthCallback completes an SSO login: verify state, exchange the code for
// an identity, upsert the admin, and issue a session cookie.
func (s *Server) handleAuthCallback(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("provider")
	prov, ok := s.providerFor(key)
	if !ok {
		http.Error(w, "unknown or disabled SSO provider", http.StatusNotFound)
		return
	}
	if errParam := r.URL.Query().Get("error"); errParam != "" {
		s.loginError(w, "登录被拒绝", fmt.Sprintf("SSO 提供方返回错误：%s", errParam))
		return
	}
	// Verify the CSRF state cookie matches the callback's state parameter.
	c, err := r.Cookie(oauthStateCookie)
	if err != nil {
		s.loginError(w, "登录会话已过期", "请重新发起登录。")
		return
	}
	want := key + ":" + r.URL.Query().Get("state")
	if r.URL.Query().Get("state") == "" || c.Value != want {
		s.loginError(w, "登录校验失败", "state 不匹配，可能是跨站请求，已终止登录。")
		return
	}
	// Clear the state cookie regardless of outcome.
	http.SetCookie(w, &http.Cookie{Name: oauthStateCookie, Value: "", Path: "/auth/", MaxAge: -1})

	code := r.URL.Query().Get("code")
	if code == "" {
		s.loginError(w, "登录失败", "未收到授权码 code。")
		return
	}
	id, err := prov.exchange(r.Context(), code, s.redirectURI(r, key))
	if err != nil {
		log.Printf("agentguard: sso exchange (%s) failed: %v", key, err)
		s.loginError(w, "登录失败", "无法从 SSO 提供方获取用户身份，请稍后再试。")
		return
	}
	if id.subject == "" {
		s.loginError(w, "登录失败", "SSO 提供方未返回有效的用户标识。")
		return
	}
	// Authorization gate: authentication proves who the user is, but only
	// admins whose email is on the allowlist may enter. This is fail-closed —
	// an empty allowlist admits no SSO user, so linking an enterprise IdP never
	// silently turns the whole tenant into console admins. The local bootstrap
	// admin is the escape hatch for managing this list.
	if id.email == "" {
		s.loginError(w, "访问被拒绝",
			"SSO 提供方未返回邮箱，无法与访问白名单匹配。请联系管理员将你的账号加入白名单，或改用本地账号登录。")
		return
	}
	allowed, err := s.store.IsSSOEmailAllowed(id.email)
	if err != nil {
		log.Printf("agentguard: allowlist check (%s) failed: %v", key, err)
		s.loginError(w, "登录失败", "无法校验访问白名单，请稍后再试。")
		return
	}
	if !allowed {
		s.loginError(w, "访问被拒绝",
			fmt.Sprintf("账号 %s 不在访问白名单中。请联系管理员将其加入后重试。", id.email))
		return
	}
	admin, err := s.store.UpsertAdmin(key, id.subject, id.name, id.email)
	if err != nil {
		log.Printf("agentguard: upsert admin (%s) failed: %v", key, err)
		s.loginError(w, "登录失败", "无法记录管理员账号。")
		return
	}
	if err := s.issueSession(w, admin); err != nil {
		log.Printf("agentguard: issue session (%s) failed: %v", key, err)
		s.loginError(w, "登录失败", "无法创建登录会话。")
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// loginError re-renders the beautified login page with an error banner, so an
// SSO failure lands the user back on a familiar screen rather than a bare page.
func (s *Server) loginError(w http.ResponseWriter, title, detail string) {
	s.renderLogin(w, http.StatusBadRequest, title+"："+detail)
}

// secureCookies reports whether cookies should carry the Secure attribute,
// derived from the console base URL being HTTPS.
func (s *Server) secureCookies() bool {
	_, baseURL := s.ssoSnapshot()
	return strings.HasPrefix(baseURL, "https://")
}

// getJSON performs an HTTP request and decodes a JSON response into out. A
// non-2xx status is returned as an error including a short body excerpt.
func doJSON(ctx context.Context, req *http.Request, out any) error {
	req = req.WithContext(ctx)
	resp, err := ssoHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("http %d: %s", resp.StatusCode, excerpt(body))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decode response: %w (%s)", err, excerpt(body))
	}
	return nil
}

func excerpt(b []byte) string {
	const max = 200
	s := strings.TrimSpace(string(b))
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

// ---------------------------------------------------------------------------
// Feishu (飞书)
// ---------------------------------------------------------------------------

type feishuProvider struct {
	clientID     string // app_id
	clientSecret string // app_secret
	authURL      string
	appTokenURL  string
	tokenURL     string
	userInfoURL  string
}

func newFeishuProvider(p config.OAuthProvider) *feishuProvider {
	return &feishuProvider{
		clientID:     p.ClientID,
		clientSecret: p.ClientSecret,
		authURL:      orDefault(p.AuthURL, "https://accounts.feishu.cn/open-apis/authen/v1/authorize"),
		appTokenURL:  "https://open.feishu.cn/open-apis/auth/v3/app_access_token/internal",
		tokenURL:     orDefault(p.TokenURL, "https://open.feishu.cn/open-apis/authen/v1/oidc/access_token"),
		userInfoURL:  orDefault(p.UserInfoURL, "https://open.feishu.cn/open-apis/authen/v1/user_info"),
	}
}

func (f *feishuProvider) authCodeURL(state, redirectURI string) string {
	q := url.Values{}
	q.Set("app_id", f.clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)
	q.Set("scope", "contact:user.base:readonly")
	return f.authURL + "?" + q.Encode()
}

func (f *feishuProvider) exchange(ctx context.Context, code, redirectURI string) (identity, error) {
	// 1) app_access_token (server-to-server credential).
	appToken, err := f.appAccessToken(ctx)
	if err != nil {
		return identity{}, fmt.Errorf("feishu app token: %w", err)
	}
	// 2) code -> user_access_token.
	var tok struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data struct {
			AccessToken string `json:"access_token"`
		} `json:"data"`
	}
	body := strings.NewReader(fmt.Sprintf(`{"grant_type":"authorization_code","code":%q}`, code))
	req, _ := http.NewRequest(http.MethodPost, f.tokenURL, body)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Authorization", "Bearer "+appToken)
	if err := doJSON(ctx, req, &tok); err != nil {
		return identity{}, fmt.Errorf("feishu token: %w", err)
	}
	if tok.Code != 0 || tok.Data.AccessToken == "" {
		return identity{}, fmt.Errorf("feishu token: code=%d msg=%s", tok.Code, tok.Msg)
	}
	// 3) user_access_token -> user info.
	var info struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data struct {
			OpenID          string `json:"open_id"`
			UnionID         string `json:"union_id"`
			Name            string `json:"name"`
			Email           string `json:"email"`
			EnterpriseEmail string `json:"enterprise_email"`
		} `json:"data"`
	}
	ureq, _ := http.NewRequest(http.MethodGet, f.userInfoURL, nil)
	ureq.Header.Set("Authorization", "Bearer "+tok.Data.AccessToken)
	if err := doJSON(ctx, ureq, &info); err != nil {
		return identity{}, fmt.Errorf("feishu userinfo: %w", err)
	}
	if info.Code != 0 {
		return identity{}, fmt.Errorf("feishu userinfo: code=%d msg=%s", info.Code, info.Msg)
	}
	subject := info.Data.UnionID
	if subject == "" {
		subject = info.Data.OpenID
	}
	email := info.Data.EnterpriseEmail
	if email == "" {
		email = info.Data.Email
	}
	return identity{subject: subject, name: info.Data.Name, email: email}, nil
}

func (f *feishuProvider) appAccessToken(ctx context.Context) (string, error) {
	var out struct {
		Code           int    `json:"code"`
		Msg            string `json:"msg"`
		AppAccessToken string `json:"app_access_token"`
	}
	body := strings.NewReader(fmt.Sprintf(`{"app_id":%q,"app_secret":%q}`, f.clientID, f.clientSecret))
	req, _ := http.NewRequest(http.MethodPost, f.appTokenURL, body)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	if err := doJSON(ctx, req, &out); err != nil {
		return "", err
	}
	if out.Code != 0 || out.AppAccessToken == "" {
		return "", fmt.Errorf("code=%d msg=%s", out.Code, out.Msg)
	}
	return out.AppAccessToken, nil
}

// ---------------------------------------------------------------------------
// DingTalk (钉钉)
// ---------------------------------------------------------------------------

type dingTalkProvider struct {
	clientID     string
	clientSecret string
	authURL      string
	tokenURL     string
	userInfoURL  string
}

func newDingTalkProvider(p config.OAuthProvider) *dingTalkProvider {
	return &dingTalkProvider{
		clientID:     p.ClientID,
		clientSecret: p.ClientSecret,
		authURL:      orDefault(p.AuthURL, "https://login.dingtalk.com/oauth2/auth"),
		tokenURL:     orDefault(p.TokenURL, "https://api.dingtalk.com/v1.0/oauth2/userAccessToken"),
		userInfoURL:  orDefault(p.UserInfoURL, "https://api.dingtalk.com/v1.0/contact/users/me"),
	}
}

func (d *dingTalkProvider) authCodeURL(state, redirectURI string) string {
	q := url.Values{}
	q.Set("client_id", d.clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("response_type", "code")
	q.Set("scope", "openid")
	q.Set("state", state)
	q.Set("prompt", "consent")
	return d.authURL + "?" + q.Encode()
}

func (d *dingTalkProvider) exchange(ctx context.Context, code, redirectURI string) (identity, error) {
	var tok struct {
		AccessToken string `json:"accessToken"`
		ExpireIn    int    `json:"expireIn"`
	}
	body := strings.NewReader(fmt.Sprintf(
		`{"clientId":%q,"clientSecret":%q,"code":%q,"grantType":"authorization_code"}`,
		d.clientID, d.clientSecret, code))
	req, _ := http.NewRequest(http.MethodPost, d.tokenURL, body)
	req.Header.Set("Content-Type", "application/json")
	if err := doJSON(ctx, req, &tok); err != nil {
		return identity{}, fmt.Errorf("dingtalk token: %w", err)
	}
	if tok.AccessToken == "" {
		return identity{}, fmt.Errorf("dingtalk token: empty accessToken")
	}
	var info struct {
		OpenID  string `json:"openId"`
		UnionID string `json:"unionId"`
		Nick    string `json:"nick"`
		Email   string `json:"email"`
	}
	ureq, _ := http.NewRequest(http.MethodGet, d.userInfoURL, nil)
	ureq.Header.Set("x-acs-dingtalk-access-token", tok.AccessToken)
	if err := doJSON(ctx, ureq, &info); err != nil {
		return identity{}, fmt.Errorf("dingtalk userinfo: %w", err)
	}
	subject := info.UnionID
	if subject == "" {
		subject = info.OpenID
	}
	return identity{subject: subject, name: info.Nick, email: info.Email}, nil
}

// ---------------------------------------------------------------------------
// Feilian (飞连) — standard OIDC authorization-code
// ---------------------------------------------------------------------------

type feilianProvider struct {
	clientID     string
	clientSecret string
	authURL      string
	tokenURL     string
	userInfoURL  string
}

func newFeilianProvider(p config.OAuthProvider) *feilianProvider {
	return &feilianProvider{
		clientID:     p.ClientID,
		clientSecret: p.ClientSecret,
		authURL:      p.AuthURL,
		tokenURL:     p.TokenURL,
		userInfoURL:  p.UserInfoURL,
	}
}

func (f *feilianProvider) authCodeURL(state, redirectURI string) string {
	q := url.Values{}
	q.Set("client_id", f.clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("response_type", "code")
	q.Set("scope", "openid profile email")
	q.Set("state", state)
	return f.authURL + "?" + q.Encode()
}

func (f *feilianProvider) exchange(ctx context.Context, code, redirectURI string) (identity, error) {
	if f.tokenURL == "" || f.userInfoURL == "" {
		return identity{}, fmt.Errorf("feilian: token_url and userinfo_url must be configured")
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", f.clientID)
	form.Set("client_secret", f.clientSecret)
	var tok struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	req, _ := http.NewRequest(http.MethodPost, f.tokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if err := doJSON(ctx, req, &tok); err != nil {
		return identity{}, fmt.Errorf("feilian token: %w", err)
	}
	if tok.AccessToken == "" {
		return identity{}, fmt.Errorf("feilian token: empty access_token")
	}
	var info struct {
		Sub               string `json:"sub"`
		Name              string `json:"name"`
		PreferredUsername string `json:"preferred_username"`
		Email             string `json:"email"`
	}
	ureq, _ := http.NewRequest(http.MethodGet, f.userInfoURL, nil)
	ureq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	ureq.Header.Set("Accept", "application/json")
	if err := doJSON(ctx, ureq, &info); err != nil {
		return identity{}, fmt.Errorf("feilian userinfo: %w", err)
	}
	name := info.Name
	if name == "" {
		name = info.PreferredUsername
	}
	return identity{subject: info.Sub, name: name, email: info.Email}, nil
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}
