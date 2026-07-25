package mgmt

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"agentguard/internal/config"
)

// consoleFixture builds a server + test HTTP server and an http.Client whose
// cookie jar carries a valid admin session, so console requests pass
// requireAdmin. It returns the client, base URL, and the store for assertions.
func consoleFixture(t *testing.T) (*http.Client, string, *Store) {
	t.Helper()
	dir := t.TempDir()
	srv, err := New(config.ServerConfig{Enabled: true, ListenAddr: "127.0.0.1:0"}, dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { srv.Store().Close() })
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	// Seed an admin and a session, then hand the client a cookie for it.
	admin, err := srv.Store().UpsertAdmin("feishu", "op-1", "Alice", "alice@example.com")
	if err != nil {
		t.Fatalf("UpsertAdmin: %v", err)
	}
	sid, err := srv.Store().CreateSession(admin.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	client := &http.Client{
		// Do not auto-follow redirects so we can assert on 303s from POSTs.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	u, _ := url.Parse(ts.URL)
	jar, _ := cookiejar.New(nil)
	jar.SetCookies(u, []*http.Cookie{{Name: sessionCookie, Value: sid}})
	client.Jar = jar
	return client, ts.URL, srv.Store()
}

func TestConsoleRequiresAuth(t *testing.T) {
	dir := t.TempDir()
	srv, err := New(config.ServerConfig{Enabled: true, ListenAddr: "127.0.0.1:0"}, dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { srv.Store().Close() })
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, path := range []string{"/", "/clients", "/policies"} {
		resp, err := client.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("GET %s unauthenticated = %d, want 303 redirect to login", path, resp.StatusCode)
		}
		if loc := resp.Header.Get("Location"); loc != "/login" {
			t.Fatalf("GET %s redirect = %q, want /login", path, loc)
		}
	}
}

func TestConsolePolicyLifecycle(t *testing.T) {
	client, base, store := consoleFixture(t)

	// Dashboard renders for an authenticated admin.
	resp, err := client.Get(base + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	body := readAll(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "已注册客户端") {
		t.Fatalf("dashboard status=%d body missing overview: %s", resp.StatusCode, body)
	}

	// Create a policy through the graphical form. Only the fields the operator
	// touches are sent; the server fills the rest from defaults.
	resp, err = client.PostForm(base+"/policies/create", url.Values{
		"name":       {"office"},
		"proxy_addr": {"127.0.0.1:19090"},
	})
	if err != nil {
		t.Fatalf("POST create policy: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create policy status = %d, want 303", resp.StatusCode)
	}
	policies, err := store.ListPolicies()
	if err != nil || len(policies) != 1 {
		t.Fatalf("ListPolicies: n=%d err=%v", len(policies), err)
	}
	if policies[0].Name != "office" {
		t.Fatalf("policy name = %q, want office", policies[0].Name)
	}
	// Stored config must be the normalized full config, not the sparse input.
	var stored config.Config
	if err := json.Unmarshal([]byte(policies[0].ConfigJSON), &stored); err != nil {
		t.Fatalf("stored config not valid JSON: %v", err)
	}
	if stored.ProxyAddr != "127.0.0.1:19090" {
		t.Fatalf("stored proxy_addr = %q, want 127.0.0.1:19090", stored.ProxyAddr)
	}

	// A config the form can produce but Validate rejects (negative sandbox
	// timeout) must be refused with 400.
	resp, err = client.PostForm(base+"/policies/create", url.Values{
		"name":       {"bad"},
		"sb_timeout": {"-5"},
	})
	if err != nil {
		t.Fatalf("POST bad policy: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad policy status = %d, want 400", resp.StatusCode)
	}

	// Enroll a client (via the API), then assign the policy through the console.
	id, _, err := store.EnrollClient("host-a", "windows/amd64", "0.1.0")
	if err != nil {
		t.Fatalf("EnrollClient: %v", err)
	}
	resp, err = client.PostForm(base+"/clients/assign", url.Values{
		"client_id": {id},
		"policy_id": {policies[0].ID},
	})
	if err != nil {
		t.Fatalf("POST assign: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("assign status = %d, want 303", resp.StatusCode)
	}
	cfg, ver, ok, err := store.ClientConfig(id)
	if err != nil || !ok {
		t.Fatalf("ClientConfig after assign: ok=%v err=%v", ok, err)
	}
	if ver != 1 || !strings.Contains(cfg, "19090") {
		t.Fatalf("assigned config v=%d cfg=%s", ver, cfg)
	}

	// The clients page should now list the enrolled host.
	resp, err = client.Get(base + "/clients")
	if err != nil {
		t.Fatalf("GET /clients: %v", err)
	}
	body = readAll(t, resp)
	if !strings.Contains(body, "host-a") {
		t.Fatalf("clients page missing host-a: %s", body)
	}

	// Edit the policy through the form: version must bump to 2.
	resp, err = client.PostForm(base+"/policies/update", url.Values{
		"id":         {policies[0].ID},
		"proxy_addr": {"127.0.0.1:19091"},
	})
	if err != nil {
		t.Fatalf("POST update: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("update status = %d, want 303", resp.StatusCode)
	}
	p, ok, err := store.PolicyByID(policies[0].ID)
	if err != nil || !ok {
		t.Fatalf("PolicyByID: ok=%v err=%v", ok, err)
	}
	if p.Version != 2 {
		t.Fatalf("policy version after edit = %d, want 2", p.Version)
	}
}

// localLoginFixture builds a server with local auth enabled (so the default
// admin is seeded) plus a redirect-suppressing, cookie-carrying client. Unlike
// consoleFixture it does not pre-inject a session — the test drives the real
// /login flow.
func localLoginFixture(t *testing.T) (*http.Client, string, *Store) {
	t.Helper()
	dir := t.TempDir()
	srv, err := New(config.ServerConfig{
		Enabled:    true,
		ListenAddr: "127.0.0.1:0",
		LocalAuth:  config.LocalAuthConfig{Enabled: true, DefaultUsername: "admin", DefaultPassword: "admin"},
	}, dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { srv.Store().Close() })
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return client, ts.URL, srv.Store()
}

func TestLocalLoginAndChangePassword(t *testing.T) {
	client, base, _ := localLoginFixture(t)

	// The login page offers the account form when local auth is enabled.
	resp, err := client.Get(base + "/login")
	if err != nil {
		t.Fatalf("GET /login: %v", err)
	}
	if body := readAll(t, resp); !strings.Contains(body, "账号登录") {
		t.Fatalf("login page missing account form: %s", body)
	}

	// A wrong password re-renders the login page with 401 and no session.
	resp, err = client.PostForm(base+"/login", url.Values{
		"username": {"admin"},
		"password": {"nope"},
	})
	if err != nil {
		t.Fatalf("POST /login wrong: %v", err)
	}
	body := readAll(t, resp)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong login status = %d, want 401", resp.StatusCode)
	}
	if !strings.Contains(body, "用户名或密码错误") {
		t.Fatalf("wrong login missing error banner: %s", body)
	}

	// Correct credentials establish a session and redirect to the dashboard.
	resp, err = client.PostForm(base+"/login", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	})
	if err != nil {
		t.Fatalf("POST /login: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login status = %d, want 303", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "/" {
		t.Fatalf("login redirect = %q, want /", loc)
	}
	u, _ := url.Parse(base)
	if len(client.Jar.Cookies(u)) == 0 {
		t.Fatal("login set no session cookie")
	}

	// The session now reaches the dashboard.
	resp, err = client.Get(base + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dashboard status = %d, want 200", resp.StatusCode)
	}
	resp.Body.Close()

	// Changing the password: mismatch is rejected without applying.
	resp, err = client.PostForm(base+"/password", url.Values{
		"current_password": {"admin"},
		"new_password":     {"s3cret"},
		"confirm_password": {"typo"},
	})
	if err != nil {
		t.Fatalf("POST /password mismatch: %v", err)
	}
	if body := readAll(t, resp); !strings.Contains(body, "两次输入的新密码不一致") {
		t.Fatalf("mismatch not reported: %s", body)
	}

	// A correct change reports success.
	resp, err = client.PostForm(base+"/password", url.Values{
		"current_password": {"admin"},
		"new_password":     {"s3cret"},
		"confirm_password": {"s3cret"},
	})
	if err != nil {
		t.Fatalf("POST /password: %v", err)
	}
	if body := readAll(t, resp); !strings.Contains(body, "密码已更新") {
		t.Fatalf("password change not confirmed: %s", body)
	}

	// The new password now logs in on a fresh client; the old one does not.
	fresh := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	freshJar, _ := cookiejar.New(nil)
	fresh.Jar = freshJar
	resp, err = fresh.PostForm(base+"/login", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	})
	if err != nil {
		t.Fatalf("POST /login old password: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old password after change status = %d, want 401", resp.StatusCode)
	}
	resp, err = fresh.PostForm(base+"/login", url.Values{
		"username": {"admin"},
		"password": {"s3cret"},
	})
	if err != nil {
		t.Fatalf("POST /login new password: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("new password login status = %d, want 303", resp.StatusCode)
	}
}

func readAll(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}
