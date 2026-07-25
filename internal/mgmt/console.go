// Admin console UI (Phase 4): the session-authenticated web pages an operator
// uses to view enrolled clients, author/assign policies, and review recent
// client activity. All handlers here run behind requireAdmin. Rendering uses
// html/template (stdlib) so output is auto-escaped and the binary stays
// dependency-free.
package mgmt

import (
	"bytes"
	"encoding/json"
	"errors"
	"html/template"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"agentguard/internal/config"
)

// onlineWindow is how recently a client must have checked in to be shown as
// "在线". It is intentionally generous relative to the default heartbeat
// interval so a single missed beat does not flap the status.
const onlineWindow = 5 * time.Minute

// tmplFuncs are the helpers every console page may call.
var tmplFuncs = template.FuncMap{
	"ts": func(sec int64) string {
		if sec == 0 {
			return "—"
		}
		return time.Unix(sec, 0).Format("2006-01-02 15:04:05")
	},
	"online": func(lastSeen int64) bool {
		return lastSeen > 0 && time.Since(time.Unix(lastSeen, 0)) <= onlineWindow
	},
	"short": func(s string) string {
		if len(s) > 12 {
			return s[:12]
		}
		return s
	},
	// lines joins a string slice one-per-line for editing in a <textarea>.
	"lines": func(ss []string) string { return strings.Join(ss, "\n") },
	// mib renders a byte count as whole mebibytes for the size input.
	"mib": func(b int64) int64 { return b >> 20 },
	// prettyjson indents stored (compact) config JSON for the read-only view.
	"prettyjson": func(s string) string {
		var buf bytes.Buffer
		if json.Indent(&buf, []byte(s), "", "  ") == nil {
			return buf.String()
		}
		return s
	},
}

// consolePages holds one fully-parsed template per page. Template block names
// are global within a set, so each page is parsed as its own set combining the
// shared layout with that page's "content" block; rendering executes "layout".
var consolePages = func() map[string]*template.Template {
	m := map[string]string{
		"dashboard":  contentDashboard,
		"clients":    contentClients,
		"policies":   policyFieldsHTML + contentPolicies,
		"editPolicy": policyFieldsHTML + contentEditPolicy,
		"password":   contentPassword,
		"settings":   contentSettings,
		"admins":     contentAdmins,
		"access":     contentAccess,
	}
	out := make(map[string]*template.Template, len(m))
	for name, content := range m {
		out[name] = template.Must(template.New(name).Funcs(tmplFuncs).Parse(layoutHTML + content))
	}
	return out
}()

// render executes a named page within the layout, buffering first so a template
// error becomes a 500 instead of a half-written page.
func (s *Server) render(w http.ResponseWriter, page string, data any) {
	tmpl, ok := consolePages[page]
	if !ok {
		http.Error(w, "unknown page", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "layout", data); err != nil {
		log.Printf("agentguard: console render %q: %v", page, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

// navData carries the fields every page's layout needs.
type navData struct {
	AdminName string
	Active    string // which nav item to highlight
}

func navFor(r *http.Request, active string) navData {
	name := "operator"
	if a, ok := adminFromContext(r.Context()); ok && a != nil && a.Name != "" {
		name = a.Name
	}
	return navData{AdminName: name, Active: active}
}

// handleDashboard renders the overview: counts plus recent client activity.
func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	// Only the site root serves the dashboard; anything else under the catch-all
	// is an unknown path.
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	clients, err := s.store.ListClients()
	if err != nil {
		http.Error(w, "list clients failed", http.StatusInternalServerError)
		return
	}
	policies, err := s.store.ListPolicies()
	if err != nil {
		http.Error(w, "list policies failed", http.StatusInternalServerError)
		return
	}
	events, err := s.store.ListEvents(20)
	if err != nil {
		http.Error(w, "list events failed", http.StatusInternalServerError)
		return
	}
	online := 0
	for _, c := range clients {
		if c.LastSeen > 0 && time.Since(time.Unix(c.LastSeen, 0)) <= onlineWindow {
			online++
		}
	}
	s.render(w, "dashboard", struct {
		Nav         navData
		ClientCount int
		OnlineCount int
		PolicyCount int
		Events      []Event
	}{navFor(r, "dashboard"), len(clients), online, len(policies), events})
}

// handleClients lists enrolled clients with an inline assign-policy form.
func (s *Server) handleClients(w http.ResponseWriter, r *http.Request) {
	clients, err := s.store.ListClients()
	if err != nil {
		http.Error(w, "list clients failed", http.StatusInternalServerError)
		return
	}
	policies, err := s.store.ListPolicies()
	if err != nil {
		http.Error(w, "list policies failed", http.StatusInternalServerError)
		return
	}
	s.render(w, "clients", struct {
		Nav      navData
		Clients  []Client
		Policies []Policy
	}{navFor(r, "clients"), clients, policies})
}

// handleAssignPolicy binds a client to a policy (POST), then returns to the
// client list. An empty policy id unassigns.
func (s *Server) handleAssignPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	clientID := r.FormValue("client_id")
	policyID := r.FormValue("policy_id")
	if clientID == "" {
		http.Error(w, "client_id required", http.StatusBadRequest)
		return
	}
	if err := s.store.AssignPolicy(clientID, policyID); err != nil {
		http.Error(w, "assign failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	detail := "unassigned"
	if policyID != "" {
		detail = "assigned policy " + policyID
	}
	_ = s.store.LogEvent(clientID, "policy.assigned", detail)
	http.Redirect(w, r, "/clients", http.StatusSeeOther)
}

// handlePolicies lists policies and renders the graphical create form.
func (s *Server) handlePolicies(w http.ResponseWriter, r *http.Request) {
	policies, err := s.store.ListPolicies()
	if err != nil {
		http.Error(w, "list policies failed", http.StatusInternalServerError)
		return
	}
	// The built-in defaults pre-fill the create form's toggles so operators
	// start from a sensible, valid baseline instead of a blank page.
	s.render(w, "policies", struct {
		Nav      navData
		Policies []Policy
		Cfg      *config.Config
	}{navFor(r, "policies"), policies, config.Default()})
}

// handleCreatePolicy builds a config from the submitted graphical form,
// validates it, and stores a new policy (POST).
func (s *Server) handleCreatePolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		http.Error(w, "name required", http.StatusBadRequest)
		return
	}
	normalized, err := policyJSONFromForm(config.Default(), r)
	if err != nil {
		http.Error(w, "invalid config: "+err.Error(), http.StatusBadRequest)
		return
	}
	if _, err := s.store.CreatePolicy(name, normalized); err != nil {
		http.Error(w, "create failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/policies", http.StatusSeeOther)
}

// handleEditPolicy renders the graphical edit form for a single policy, decoded
// from its stored config JSON (GET ?id=).
func (s *Server) handleEditPolicy(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	p, ok, err := s.store.PolicyByID(id)
	if err != nil {
		http.Error(w, "lookup failed", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	cfg := config.Default()
	if err := json.Unmarshal([]byte(p.ConfigJSON), cfg); err != nil {
		http.Error(w, "stored policy config invalid", http.StatusInternalServerError)
		return
	}
	s.render(w, "editPolicy", struct {
		Nav    navData
		Policy Policy
		Cfg    *config.Config
	}{navFor(r, "policies"), p, cfg})
}

// handleUpdatePolicy rebuilds a policy's config from the submitted form and
// saves it, bumping its version so assigned clients pick it up (POST). The
// existing stored config is used as the base so sections not exposed in the
// form (server/control/update/providers) are preserved rather than reset.
func (s *Server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	id := r.FormValue("id")
	if id == "" {
		http.Error(w, "id required", http.StatusBadRequest)
		return
	}
	base := config.Default()
	if p, ok, err := s.store.PolicyByID(id); err == nil && ok {
		_ = json.Unmarshal([]byte(p.ConfigJSON), base)
	}
	normalized, err := policyJSONFromForm(base, r)
	if err != nil {
		http.Error(w, "invalid config: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.store.UpdatePolicy(id, normalized); err != nil {
		http.Error(w, "update failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/policies", http.StatusSeeOther)
}

// handlePassword renders (GET) and processes (POST) a change-password form for
// the built-in local admin. SSO-authenticated operators have no local password,
// so the page tells them the action does not apply to their account.
func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request) {
	admin, _ := adminFromContext(r.Context())
	isLocal := admin != nil && admin.Provider == LocalProvider

	if r.Method != http.MethodPost {
		s.renderPassword(w, r, isLocal, "", "")
		return
	}
	if !isLocal {
		s.renderPassword(w, r, isLocal, "", "当前账号通过 SSO 登录，无法在此修改密码。")
		return
	}
	current := r.FormValue("current_password")
	next := r.FormValue("new_password")
	confirm := r.FormValue("confirm_password")
	if next == "" {
		s.renderPassword(w, r, isLocal, "", "新密码不能为空。")
		return
	}
	if next != confirm {
		s.renderPassword(w, r, isLocal, "", "两次输入的新密码不一致。")
		return
	}
	if err := s.store.ChangeLocalPassword(admin.ID, current, next); err != nil {
		if errors.Is(err, ErrWrongPassword) {
			s.renderPassword(w, r, isLocal, "", "当前密码不正确。")
			return
		}
		log.Printf("agentguard: change password (%s) failed: %v", admin.ID, err)
		s.renderPassword(w, r, isLocal, "", "修改密码失败，请稍后再试。")
		return
	}
	s.renderPassword(w, r, isLocal, "密码已更新。", "")
}

// renderPassword renders the change-password console page with an optional
// success or error banner.
func (s *Server) renderPassword(w http.ResponseWriter, r *http.Request, isLocal bool, okMsg, errMsg string) {
	s.render(w, "password", struct {
		Nav     navData
		IsLocal bool
		OK      string
		Err     string
	}{navFor(r, "password"), isLocal, okMsg, errMsg})
}

// handleSettings renders (GET) and applies (POST) the runtime SSO configuration
// and console base URL. Changes are validated, persisted, and swapped in
// atomically by s.applySSO, so they survive a restart without touching the
// config file. A blank secret field means "keep the existing secret", so an
// admin can edit other fields without re-typing credentials (and secrets are
// never rendered back into the page).
func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.renderSettings(w, r, "", "")
		return
	}
	cur, _ := s.ssoSnapshot()
	keepSecret := func(submitted, existing string) string {
		if strings.TrimSpace(submitted) == "" {
			return existing
		}
		return strings.TrimSpace(submitted)
	}
	sso := config.SSOConfig{
		Feishu: config.OAuthProvider{
			Enabled:      r.FormValue("feishu_enabled") == "on",
			ClientID:     strings.TrimSpace(r.FormValue("feishu_client_id")),
			ClientSecret: keepSecret(r.FormValue("feishu_client_secret"), cur.Feishu.ClientSecret),
			AuthURL:      strings.TrimSpace(r.FormValue("feishu_auth_url")),
			TokenURL:     strings.TrimSpace(r.FormValue("feishu_token_url")),
			UserInfoURL:  strings.TrimSpace(r.FormValue("feishu_userinfo_url")),
		},
		DingTalk: config.OAuthProvider{
			Enabled:      r.FormValue("dingtalk_enabled") == "on",
			ClientID:     strings.TrimSpace(r.FormValue("dingtalk_client_id")),
			ClientSecret: keepSecret(r.FormValue("dingtalk_client_secret"), cur.DingTalk.ClientSecret),
			AuthURL:      strings.TrimSpace(r.FormValue("dingtalk_auth_url")),
			TokenURL:     strings.TrimSpace(r.FormValue("dingtalk_token_url")),
			UserInfoURL:  strings.TrimSpace(r.FormValue("dingtalk_userinfo_url")),
		},
		Feilian: config.OAuthProvider{
			Enabled:      r.FormValue("feilian_enabled") == "on",
			ClientID:     strings.TrimSpace(r.FormValue("feilian_client_id")),
			ClientSecret: keepSecret(r.FormValue("feilian_client_secret"), cur.Feilian.ClientSecret),
			AuthURL:      strings.TrimSpace(r.FormValue("feilian_auth_url")),
			TokenURL:     strings.TrimSpace(r.FormValue("feilian_token_url")),
			UserInfoURL:  strings.TrimSpace(r.FormValue("feilian_userinfo_url")),
		},
	}
	if err := s.applySSO(sso, r.FormValue("base_url")); err != nil {
		s.renderSettings(w, r, "", "保存失败："+err.Error())
		return
	}
	s.renderSettings(w, r, "SSO 配置已保存并立即生效。", "")
}

// renderSettings draws the settings page pre-filled with the current config
// (secrets excluded — the template only reflects whether one is set).
func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, okMsg, errMsg string) {
	sso, baseURL := s.ssoSnapshot()
	s.render(w, "settings", struct {
		Nav     navData
		SSO     config.SSOConfig
		BaseURL string
		OK      string
		Err     string
	}{navFor(r, "settings"), sso, baseURL, okMsg, errMsg})
}

// handleAdmins lists all admins (local + SSO) and offers a create-local-admin
// form plus per-row delete.
func (s *Server) handleAdmins(w http.ResponseWriter, r *http.Request) {
	s.renderAdmins(w, r, "", "")
}

// renderAdmins loads the admin list and draws the admins page. The currently
// logged-in admin's row is marked so it cannot delete itself.
func (s *Server) renderAdmins(w http.ResponseWriter, r *http.Request, okMsg, errMsg string) {
	admins, err := s.store.ListAdmins()
	if err != nil {
		http.Error(w, "list admins failed", http.StatusInternalServerError)
		return
	}
	curID := ""
	if a, ok := adminFromContext(r.Context()); ok && a != nil {
		curID = a.ID
	}
	s.render(w, "admins", struct {
		Nav       navData
		Admins    []Admin
		CurrentID string
		OK        string
		Err       string
	}{navFor(r, "admins"), admins, curID, okMsg, errMsg})
}

// handleCreateAdmin creates a new local username/password admin (POST).
func (s *Server) handleCreateAdmin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	if username == "" || password == "" {
		s.renderAdmins(w, r, "", "用户名和密码不能为空。")
		return
	}
	if err := s.store.CreateLocalAdmin(username, password); err != nil {
		if errors.Is(err, ErrAdminExists) {
			s.renderAdmins(w, r, "", "该用户名已存在。")
			return
		}
		log.Printf("agentguard: create local admin (%q) failed: %v", username, err)
		s.renderAdmins(w, r, "", "创建管理员失败，请稍后再试。")
		return
	}
	http.Redirect(w, r, "/admins", http.StatusSeeOther)
}

// handleDeleteAdmin removes an admin (POST). It refuses to delete the currently
// logged-in account, and refuses to delete the last local admin so the console
// can never be locked out of its bootstrap/emergency entry.
func (s *Server) handleDeleteAdmin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := r.FormValue("id")
	if id == "" {
		http.Error(w, "id required", http.StatusBadRequest)
		return
	}
	if a, ok := adminFromContext(r.Context()); ok && a != nil && a.ID == id {
		s.renderAdmins(w, r, "", "不能删除当前登录的账号。")
		return
	}
	admins, err := s.store.ListAdmins()
	if err != nil {
		http.Error(w, "list admins failed", http.StatusInternalServerError)
		return
	}
	localCount := 0
	var target *Admin
	for i := range admins {
		if admins[i].Provider == LocalProvider {
			localCount++
		}
		if admins[i].ID == id {
			target = &admins[i]
		}
	}
	if target != nil && target.Provider == LocalProvider && localCount <= 1 {
		s.renderAdmins(w, r, "", "无法删除最后一个本地管理员，否则将失去应急登录入口。")
		return
	}
	if err := s.store.DeleteAdmin(id); err != nil {
		log.Printf("agentguard: delete admin (%q) failed: %v", id, err)
		s.renderAdmins(w, r, "", "删除失败："+err.Error())
		return
	}
	http.Redirect(w, r, "/admins", http.StatusSeeOther)
}

// handleAccess renders the SSO email allowlist.
func (s *Server) handleAccess(w http.ResponseWriter, r *http.Request) {
	s.renderAccess(w, r, "", "")
}

// renderAccess loads the allowlist and draws the access-control page.
func (s *Server) renderAccess(w http.ResponseWriter, r *http.Request, okMsg, errMsg string) {
	entries, err := s.store.ListSSOAllow()
	if err != nil {
		http.Error(w, "list allowlist failed", http.StatusInternalServerError)
		return
	}
	s.render(w, "access", struct {
		Nav     navData
		Entries []SSOAllow
		OK      string
		Err     string
	}{navFor(r, "access"), entries, okMsg, errMsg})
}

// handleAllowEmail adds an email to the SSO allowlist (POST).
func (s *Server) handleAllowEmail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	email := strings.TrimSpace(r.FormValue("email"))
	if email == "" {
		s.renderAccess(w, r, "", "邮箱不能为空。")
		return
	}
	if err := s.store.AllowSSOEmail(email, r.FormValue("note")); err != nil {
		s.renderAccess(w, r, "", "添加失败："+err.Error())
		return
	}
	http.Redirect(w, r, "/access", http.StatusSeeOther)
}

// handleRemoveEmail removes an email from the allowlist and revokes any live
// SSO sessions/admins for it (POST).
func (s *Server) handleRemoveEmail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	email := strings.TrimSpace(r.FormValue("email"))
	if email == "" {
		http.Error(w, "email required", http.StatusBadRequest)
		return
	}
	if err := s.store.RemoveSSOEmail(email); err != nil {
		log.Printf("agentguard: remove sso email (%q) failed: %v", email, err)
		s.renderAccess(w, r, "", "移除失败："+err.Error())
		return
	}
	http.Redirect(w, r, "/access", http.StatusSeeOther)
}

// policyJSONFromForm applies the submitted graphical policy form onto base,
// validates the resulting config, and returns its canonical marshalled form.
// base carries the sections not exposed in the form (server/control/update/
// providers) so they survive an edit unchanged.
func policyJSONFromForm(base *config.Config, r *http.Request) (string, error) {
	cfg := applyPolicyForm(base, r)
	if err := cfg.Validate(); err != nil {
		return "", err
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// applyPolicyForm overlays the submitted form values onto cfg in place and
// returns it. Checkboxes are authoritative (absent = off); text/number inputs
// left blank fall back to cfg's current value so the form never silently blanks
// a field the operator did not touch.
func applyPolicyForm(cfg *config.Config, r *http.Request) *config.Config {
	cfg.FailOpen = r.FormValue("fail_open") == "on"
	if v := strings.TrimSpace(r.FormValue("proxy_addr")); v != "" {
		cfg.ProxyAddr = v
	}
	cfg.DiscoveryInterval = formInt(r, "discovery_interval", cfg.DiscoveryInterval)
	if v := strings.TrimSpace(r.FormValue("max_inspect_mib")); v != "" {
		if mib, err := strconv.ParseInt(v, 10, 64); err == nil && mib >= 0 {
			cfg.MaxInspectBytes = mib << 20
		}
	}

	g := &cfg.Guardrails
	g.Enabled = r.FormValue("g_enabled") == "on"
	g.DetectPII = r.FormValue("g_detect_pii") == "on"
	g.DetectSecrets = r.FormValue("g_detect_secrets") == "on"
	g.DetectInjection = r.FormValue("g_detect_injection") == "on"
	g.Reversible = r.FormValue("g_reversible") == "on"
	g.ScanFiles = r.FormValue("g_scan_files") == "on"
	g.OnSecret = actionOr(r.FormValue("g_on_secret"), g.OnSecret)
	g.OnPII = actionOr(r.FormValue("g_on_pii"), g.OnPII)
	g.OnInjection = actionOr(r.FormValue("g_on_injection"), g.OnInjection)
	g.OnFileSensitive = actionOr(r.FormValue("g_on_file_sensitive"), g.OnFileSensitive)
	g.OnUninspectable = actionOr(r.FormValue("g_on_uninspectable"), g.OnUninspectable)
	g.OCRCommand = strings.TrimSpace(r.FormValue("g_ocr_command"))
	g.FileConverter = strings.TrimSpace(r.FormValue("g_file_converter"))

	cfg.Policy.Enabled = r.FormValue("p_enabled") == "on"
	if e := strings.ToLower(strings.TrimSpace(r.FormValue("p_default_effect"))); e == "allow" || e == "deny" {
		cfg.Policy.DefaultEffect = e
	}
	cfg.Policy.Rules = parseRules(r)

	cfg.Sandbox.Enabled = r.FormValue("sb_enabled") == "on"
	cfg.Sandbox.WorkDir = strings.TrimSpace(r.FormValue("sb_workdir"))
	cfg.Sandbox.TimeoutSec = formInt(r, "sb_timeout", cfg.Sandbox.TimeoutSec)
	cfg.Sandbox.AllowedCmds = splitLines(r.FormValue("sb_allowed_cmds"))

	cfg.Audit.Enabled = r.FormValue("au_enabled") == "on"
	cfg.Audit.Console = r.FormValue("au_console") == "on"
	cfg.Audit.File = strings.TrimSpace(r.FormValue("au_file"))
	return cfg
}

// parseRules reassembles policy rules from the parallel same-named form arrays
// the rules table submits. Fully-blank rows are skipped; a blank match field
// defaults to "*" and an unrecognized effect defaults to "deny" (fail-closed).
func parseRules(r *http.Request) []config.PolicyRule {
	names := r.Form["rule_name"]
	procs := r.Form["rule_process"]
	eps := r.Form["rule_endpoint"]
	tools := r.Form["rule_tool"]
	effects := r.Form["rule_effect"]
	at := func(ss []string, i int) string {
		if i < len(ss) {
			return strings.TrimSpace(ss[i])
		}
		return ""
	}
	var rules []config.PolicyRule
	for i := range names {
		name := at(names, i)
		proc := at(procs, i)
		ep := at(eps, i)
		tool := at(tools, i)
		eff := strings.ToLower(at(effects, i))
		if name == "" && proc == "" && ep == "" && tool == "" {
			continue
		}
		if proc == "" {
			proc = "*"
		}
		if ep == "" {
			ep = "*"
		}
		if tool == "" {
			tool = "*"
		}
		if eff != "allow" && eff != "deny" {
			eff = "deny"
		}
		rules = append(rules, config.PolicyRule{Name: name, Process: proc, Endpoint: ep, Tool: tool, Effect: eff})
	}
	return rules
}

// actionOr returns v if it is a valid guardrail action, else the fallback def.
func actionOr(v, def string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "allow", "redact", "block":
		return strings.ToLower(strings.TrimSpace(v))
	}
	return def
}

// formInt parses an integer form field, returning def when blank or malformed.
func formInt(r *http.Request, key string, def int) int {
	v := strings.TrimSpace(r.FormValue(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

// splitLines splits a textarea value into trimmed, non-empty lines.
func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// layoutHTML is the shared page chrome; each page supplies a "content" block.
const layoutHTML = `
{{define "layout"}}<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AgentGuard 控制台</title>
<style>
 body{font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:0;color:#1b1f24;background:#f6f8fa}
 header{background:#24292f;color:#fff;padding:10px 20px;display:flex;align-items:center;gap:20px}
 header h1{font-size:16px;margin:0}
 nav a{color:#c9d1d9;text-decoration:none;margin-right:16px}
 nav a.active{color:#fff;font-weight:600;border-bottom:2px solid #2da44e;padding-bottom:6px}
 .who{margin-left:auto;color:#c9d1d9}
 .who a{color:#79c0ff}
 main{max-width:1000px;margin:24px auto;padding:0 20px}
 .cards{display:flex;gap:16px;margin-bottom:24px}
 .card{flex:1;background:#fff;border:1px solid #d0d7de;border-radius:6px;padding:16px}
 .card .n{font-size:28px;font-weight:600}
 .card .l{color:#57606a}
 table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #d0d7de;border-radius:6px;overflow:hidden}
 th,td{text-align:left;padding:8px 12px;border-bottom:1px solid #eaeef2;vertical-align:top}
 th{background:#f6f8fa;font-weight:600}
 tr:last-child td{border-bottom:none}
 .dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}
 .on{background:#2da44e}.off{background:#cf222e}
 code{background:#eff1f3;padding:1px 4px;border-radius:3px;font-size:12px}
 form.inline{display:flex;gap:6px;margin:0}
 select,input[type=text],input[type=number],textarea{font:inherit;padding:5px 8px;border:1px solid #d0d7de;border-radius:6px;background:#fff}
 textarea{width:100%;min-height:90px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
 button{font:inherit;padding:5px 12px;border:1px solid rgba(27,31,36,.15);border-radius:6px;background:#2da44e;color:#fff;cursor:pointer}
 button.sec{background:#f6f8fa;color:#24292f}
 h2{font-size:18px}
 h3{font-size:15px;margin:0 0 10px}
 .panel{background:#fff;border:1px solid #d0d7de;border-radius:6px;padding:16px;margin-top:16px}
 .muted{color:#57606a}
 a.btn{display:inline-block;text-decoration:none;padding:5px 12px;border-radius:6px;border:1px solid #d0d7de;color:#24292f}
 summary{cursor:pointer;font-weight:600}
 .field{margin:10px 0}
 .field label.lbl{display:block;font-weight:600;margin-bottom:4px}
 .field .hint{color:#57606a;font-size:12px;margin:2px 0 0}
 .checks label{display:inline-flex;align-items:center;gap:6px;margin:0 18px 8px 0}
 .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
 pre{background:#eff1f3;border-radius:6px;padding:12px;overflow:auto;font-size:12px;margin:0}
</style></head><body>
<header>
 <h1>AgentGuard</h1>
 <nav>
  <a href="/" class="{{if eq .Nav.Active "dashboard"}}active{{end}}">概览</a>
  <a href="/clients" class="{{if eq .Nav.Active "clients"}}active{{end}}">客户端</a>
  <a href="/policies" class="{{if eq .Nav.Active "policies"}}active{{end}}">策略</a>
  <a href="/access" class="{{if eq .Nav.Active "access"}}active{{end}}">访问控制</a>
  <a href="/admins" class="{{if eq .Nav.Active "admins"}}active{{end}}">管理员</a>
  <a href="/settings" class="{{if eq .Nav.Active "settings"}}active{{end}}">设置</a>
 </nav>
 <span class="who">{{.Nav.AdminName}} · <a href="/password">修改密码</a> · <a href="/logout">退出</a></span>
</header>
<main>{{template "content" .}}</main>
</body></html>{{end}}`

const contentDashboard = `
{{define "content"}}
<div class="cards">
 <div class="card"><div class="n">{{.ClientCount}}</div><div class="l">已注册客户端</div></div>
 <div class="card"><div class="n">{{.OnlineCount}}</div><div class="l">近 5 分钟在线</div></div>
 <div class="card"><div class="n">{{.PolicyCount}}</div><div class="l">策略数</div></div>
</div>
<h2>最近活动</h2>
<table>
 <tr><th>时间</th><th>客户端</th><th>事件</th><th>详情</th></tr>
 {{range .Events}}
 <tr><td>{{ts .At}}</td><td><code>{{short .ClientID}}</code></td><td>{{.Event}}</td><td class="muted">{{.Detail}}</td></tr>
 {{else}}
 <tr><td colspan="4" class="muted">暂无活动记录。</td></tr>
 {{end}}
</table>
{{end}}`

const contentClients = `
{{define "content"}}
<h2>客户端</h2>
<table>
 <tr><th>状态</th><th>主机名</th><th>平台</th><th>版本</th><th>最近心跳</th><th>分配策略</th></tr>
 {{range .Clients}}
 <tr>
  <td>{{if online .LastSeen}}<span class="dot on"></span>在线{{else}}<span class="dot off"></span>离线{{end}}</td>
  <td>{{.Hostname}}<br><code>{{short .ID}}</code></td>
  <td>{{.Platform}}</td>
  <td>{{.Version}}</td>
  <td>{{ts .LastSeen}}</td>
  <td>
   <form class="inline" method="post" action="/clients/assign">
    <input type="hidden" name="client_id" value="{{.ID}}">
    <select name="policy_id">
     <option value="">（未分配）</option>
     {{$pid := .PolicyID}}
     {{range $.Policies}}
      <option value="{{.ID}}" {{if eq .ID $pid}}selected{{end}}>{{.Name}} (v{{.Version}})</option>
     {{end}}
    </select>
    <button type="submit">保存</button>
   </form>
  </td>
 </tr>
 {{else}}
 <tr><td colspan="6" class="muted">尚无客户端注册。请在客户端配置 control 段并指向本服务器。</td></tr>
 {{end}}
</table>
{{end}}`

// policyFieldsHTML is the shared graphical policy editor. Its dot is a
// *config.Config, so both the create form (defaults) and the edit form (the
// decoded stored config) render the same controls pre-filled. Field names match
// what applyPolicyForm reads back on submit.
const policyFieldsHTML = `
{{define "policyfields"}}
<div class="panel">
 <h3>内容护栏（DLP）</h3>
 <div class="checks">
  <label><input type="checkbox" name="g_enabled" {{if .Guardrails.Enabled}}checked{{end}}> 启用护栏</label>
  <label><input type="checkbox" name="g_detect_pii" {{if .Guardrails.DetectPII}}checked{{end}}> 检测个人信息(PII)</label>
  <label><input type="checkbox" name="g_detect_secrets" {{if .Guardrails.DetectSecrets}}checked{{end}}> 检测密钥/凭据</label>
  <label><input type="checkbox" name="g_detect_injection" {{if .Guardrails.DetectInjection}}checked{{end}}> 检测提示注入</label>
  <label><input type="checkbox" name="g_reversible" {{if .Guardrails.Reversible}}checked{{end}}> 可逆脱敏(令牌化还原)</label>
  <label><input type="checkbox" name="g_scan_files" {{if .Guardrails.ScanFiles}}checked{{end}}> 扫描文件/图片附件</label>
 </div>
 <div class="grid">
  <div class="field"><label class="lbl">命中密钥时</label>
   <select name="g_on_secret">{{template "actionopts" .Guardrails.OnSecret}}</select></div>
  <div class="field"><label class="lbl">命中个人信息时</label>
   <select name="g_on_pii">{{template "actionopts" .Guardrails.OnPII}}</select></div>
  <div class="field"><label class="lbl">命中提示注入时</label>
   <select name="g_on_injection">{{template "actionopts" .Guardrails.OnInjection}}</select></div>
 </div>
</div>

<div class="panel">
 <h3>授权策略</h3>
 <div class="field">
  <label class="lbl"><input type="checkbox" name="p_enabled" {{if .Policy.Enabled}}checked{{end}}> 启用授权策略</label>
 </div>
 <div class="field">
  <label class="lbl">默认动作（无规则命中时）</label>
  <select name="p_default_effect">
   <option value="allow" {{if eq .Policy.DefaultEffect "allow"}}selected{{end}}>允许 (allow)</option>
   <option value="deny" {{if eq .Policy.DefaultEffect "deny"}}selected{{end}}>拒绝 (deny)</option>
  </select>
 </div>
 <p class="hint">规则自上而下匹配，首个命中者生效。匹配项支持通配符 <code>*</code>，留空即视为 <code>*</code>（匹配任意）。</p>
 <table id="ruletable">
  <tr><th>名称</th><th>进程</th><th>端点</th><th>工具</th><th>动作</th><th></th></tr>
  {{range .Policy.Rules}}
  <tr>
   <td><input type="text" name="rule_name" value="{{.Name}}" placeholder="规则名"></td>
   <td><input type="text" name="rule_process" value="{{.Process}}" placeholder="*"></td>
   <td><input type="text" name="rule_endpoint" value="{{.Endpoint}}" placeholder="*"></td>
   <td><input type="text" name="rule_tool" value="{{.Tool}}" placeholder="*"></td>
   <td><select name="rule_effect">
    <option value="allow" {{if eq .Effect "allow"}}selected{{end}}>允许</option>
    <option value="deny" {{if eq .Effect "deny"}}selected{{end}}>拒绝</option>
   </select></td>
   <td><button type="button" class="sec" onclick="agDelRule(this)">删除</button></td>
  </tr>
  {{end}}
  <tr>
   <td><input type="text" name="rule_name" placeholder="规则名"></td>
   <td><input type="text" name="rule_process" placeholder="*"></td>
   <td><input type="text" name="rule_endpoint" placeholder="*"></td>
   <td><input type="text" name="rule_tool" placeholder="*"></td>
   <td><select name="rule_effect"><option value="allow">允许</option><option value="deny">拒绝</option></select></td>
   <td><button type="button" class="sec" onclick="agDelRule(this)">删除</button></td>
  </tr>
 </table>
 <p><button type="button" class="sec" onclick="agAddRule()">+ 添加规则</button></p>
 <template id="ruletpl">
  <tr>
   <td><input type="text" name="rule_name" placeholder="规则名"></td>
   <td><input type="text" name="rule_process" placeholder="*"></td>
   <td><input type="text" name="rule_endpoint" placeholder="*"></td>
   <td><input type="text" name="rule_tool" placeholder="*"></td>
   <td><select name="rule_effect"><option value="allow">允许</option><option value="deny">拒绝</option></select></td>
   <td><button type="button" class="sec" onclick="agDelRule(this)">删除</button></td>
  </tr>
 </template>
</div>

<div class="panel">
 <h3>沙箱</h3>
 <div class="field">
  <label class="lbl"><input type="checkbox" name="sb_enabled" {{if .Sandbox.Enabled}}checked{{end}}> 启用沙箱</label>
 </div>
 <div class="grid">
  <div class="field"><label class="lbl">超时（秒，0 = 不限）</label>
   <input type="number" name="sb_timeout" min="0" value="{{.Sandbox.TimeoutSec}}"></div>
  <div class="field"><label class="lbl">工作目录（留空 = 默认）</label>
   <input type="text" name="sb_workdir" value="{{.Sandbox.WorkDir}}" placeholder="留空使用默认" style="width:100%"></div>
 </div>
 <div class="field"><label class="lbl">允许执行的命令（每行一条，留空 = 全部禁止）</label>
  <textarea name="sb_allowed_cmds" placeholder="git&#10;python">{{lines .Sandbox.AllowedCmds}}</textarea></div>
</div>

<div class="panel">
 <h3>审计</h3>
 <div class="checks">
  <label><input type="checkbox" name="au_enabled" {{if .Audit.Enabled}}checked{{end}}> 启用审计日志</label>
  <label><input type="checkbox" name="au_console" {{if .Audit.Console}}checked{{end}}> 同时输出到控制台(stderr)</label>
 </div>
 <div class="field"><label class="lbl">日志文件路径（留空 = 标准输出）</label>
  <input type="text" name="au_file" value="{{.Audit.File}}" placeholder="留空写入 stdout" style="width:100%"></div>
</div>

<details class="panel">
 <summary>高级设置</summary>
 <div class="grid" style="margin-top:12px">
  <div class="field"><label class="lbl">代理监听地址</label>
   <input type="text" name="proxy_addr" value="{{.ProxyAddr}}" placeholder="127.0.0.1:8899"></div>
  <div class="field"><label class="lbl">进程发现间隔（秒）</label>
   <input type="number" name="discovery_interval" min="0" value="{{.DiscoveryInterval}}"></div>
  <div class="field"><label class="lbl">最大检查体积（MiB，0 = 默认）</label>
   <input type="number" name="max_inspect_mib" min="0" value="{{mib .MaxInspectBytes}}"></div>
 </div>
 <div class="field">
  <label class="lbl"><input type="checkbox" name="fail_open" {{if .FailOpen}}checked{{end}}> 扫描器出错时放行（fail-open）</label>
  <p class="hint">默认关闭：扫描器异常时拒绝流量（fail-closed），更安全。</p>
 </div>
 <div class="grid">
  <div class="field"><label class="lbl">命中敏感文件时</label>
   <select name="g_on_file_sensitive">
    <option value="block" {{if eq .Guardrails.OnFileSensitive "block"}}selected{{end}}>拦截 (block)</option>
    <option value="allow" {{if eq .Guardrails.OnFileSensitive "allow"}}selected{{end}}>允许 (allow)</option>
   </select></div>
  <div class="field"><label class="lbl">无法检查的附件</label>
   <select name="g_on_uninspectable">
    <option value="block" {{if eq .Guardrails.OnUninspectable "block"}}selected{{end}}>拦截 (block)</option>
    <option value="allow" {{if eq .Guardrails.OnUninspectable "allow"}}selected{{end}}>允许 (allow)</option>
   </select></div>
  <div class="field"><label class="lbl">OCR 命令</label>
   <input type="text" name="g_ocr_command" value="{{.Guardrails.OCRCommand}}" placeholder="tesseract"></div>
  <div class="field"><label class="lbl">文件转换命令（可选）</label>
   <input type="text" name="g_file_converter" value="{{.Guardrails.FileConverter}}" placeholder="pdftoppm -png -r 150 -singlefile"></div>
 </div>
</details>
<script>
 function agAddRule(){
  var t=document.getElementById('ruletpl');
  var tb=document.getElementById('ruletable');
  tb.appendChild(t.content.cloneNode(true));
 }
 function agDelRule(btn){
  var row=btn.closest('tr');
  var body=row.parentNode;
  if(body.querySelectorAll('input[name=rule_name]').length>1){row.remove();}
  else{row.querySelectorAll('input').forEach(function(i){i.value='';});}
 }
</script>
{{end}}
{{define "actionopts"}}
 <option value="allow" {{if eq . "allow"}}selected{{end}}>允许 (allow)</option>
 <option value="redact" {{if eq . "redact"}}selected{{end}}>脱敏 (redact)</option>
 <option value="block" {{if eq . "block"}}selected{{end}}>拦截 (block)</option>
{{end}}`

const contentPolicies = `
{{define "content"}}
<h2>策略</h2>
<table>
 <tr><th>名称</th><th>版本</th><th>更新时间</th><th></th></tr>
 {{range .Policies}}
 <tr><td>{{.Name}}</td><td>v{{.Version}}</td><td>{{ts .UpdatedAt}}</td><td><a class="btn" href="/policies/edit?id={{.ID}}">编辑</a></td></tr>
 {{else}}
 <tr><td colspan="4" class="muted">尚无策略。</td></tr>
 {{end}}
</table>
<h2 style="margin-top:28px">新建策略</h2>
<form method="post" action="/policies/create">
 <div class="panel">
  <div class="field"><label class="lbl">策略名称</label>
   <input type="text" name="name" placeholder="例如：办公网默认策略" style="width:320px"></div>
 </div>
 {{template "policyfields" .Cfg}}
 <p style="margin-top:16px"><button type="submit">创建策略</button></p>
</form>
{{end}}`

const contentEditPolicy = `
{{define "content"}}
<h2>编辑策略：{{.Policy.Name}} <span class="muted">(v{{.Policy.Version}})</span></h2>
<form method="post" action="/policies/update">
 <input type="hidden" name="id" value="{{.Policy.ID}}">
 {{template "policyfields" .Cfg}}
 <p style="margin-top:16px"><button type="submit">保存（版本 +1）</button> <a class="btn" href="/policies">取消</a></p>
 <p class="muted">保存后版本号自增，已分配该策略的客户端将在下次心跳时拉取更新。</p>
</form>
<details class="panel">
 <summary>查看原始 JSON 配置（只读）</summary>
 <pre style="margin-top:12px"><code>{{prettyjson .Policy.ConfigJSON}}</code></pre>
</details>
{{end}}`

const contentPassword = `
{{define "content"}}
<h2>修改密码</h2>
{{if .OK}}<div class="panel" style="border-color:#2da44e"><p style="color:#2da44e;margin:0">{{.OK}}</p></div>{{end}}
{{if .Err}}<div class="panel" style="border-color:#cf222e"><p style="color:#cf222e;margin:0">{{.Err}}</p></div>{{end}}
<div class="panel">
{{if .IsLocal}}
 <form method="post" action="/password">
  <p><input type="password" name="current_password" placeholder="当前密码" style="width:280px"></p>
  <p><input type="password" name="new_password" placeholder="新密码" style="width:280px"></p>
  <p><input type="password" name="confirm_password" placeholder="确认新密码" style="width:280px"></p>
  <p><button type="submit">更新密码</button></p>
 </form>
{{else}}
 <p class="muted">当前账号通过企业 SSO 登录，密码由身份提供方管理，无法在此修改。</p>
{{end}}
</div>
{{end}}`

const contentSettings = `
{{define "content"}}
<h2>SSO 与访问配置</h2>
{{if .OK}}<div class="panel" style="border-color:#2da44e"><p style="color:#2da44e;margin:0">{{.OK}}</p></div>{{end}}
{{if .Err}}<div class="panel" style="border-color:#cf222e"><p style="color:#cf222e;margin:0">{{.Err}}</p></div>{{end}}
<form method="post" action="/settings">
 <div class="panel">
  <h2>控制台 Base URL</h2>
  <p class="muted">SSO 回调地址由此推导（例如 <code>https://console.example.com</code>）。留空则按请求 Host 推断，反向代理/HTTPS 环境下建议显式配置。</p>
  <p><input type="text" name="base_url" value="{{.BaseURL}}" placeholder="https://console.example.com" style="width:420px"></p>
 </div>

 <div class="panel">
  <h2>飞书（Feishu）</h2>
  <p><label><input type="checkbox" name="feishu_enabled" {{if .SSO.Feishu.Enabled}}checked{{end}}> 启用</label></p>
  <p><input type="text" name="feishu_client_id" value="{{.SSO.Feishu.ClientID}}" placeholder="App ID (client_id)" style="width:420px"></p>
  <p><input type="password" name="feishu_client_secret" placeholder="{{if .SSO.Feishu.ClientSecret}}已配置，留空保持不变{{else}}App Secret (client_secret){{end}}" style="width:420px"></p>
  <p class="muted">授权/令牌/用户信息端点留空则使用飞书默认地址。</p>
  <p><input type="text" name="feishu_auth_url" value="{{.SSO.Feishu.AuthURL}}" placeholder="auth_url（可选）" style="width:420px"></p>
  <p><input type="text" name="feishu_token_url" value="{{.SSO.Feishu.TokenURL}}" placeholder="token_url（可选）" style="width:420px"></p>
  <p><input type="text" name="feishu_userinfo_url" value="{{.SSO.Feishu.UserInfoURL}}" placeholder="userinfo_url（可选）" style="width:420px"></p>
 </div>

 <div class="panel">
  <h2>钉钉（DingTalk）</h2>
  <p><label><input type="checkbox" name="dingtalk_enabled" {{if .SSO.DingTalk.Enabled}}checked{{end}}> 启用</label></p>
  <p><input type="text" name="dingtalk_client_id" value="{{.SSO.DingTalk.ClientID}}" placeholder="client_id" style="width:420px"></p>
  <p><input type="password" name="dingtalk_client_secret" placeholder="{{if .SSO.DingTalk.ClientSecret}}已配置，留空保持不变{{else}}client_secret{{end}}" style="width:420px"></p>
  <p class="muted">授权/令牌/用户信息端点留空则使用钉钉默认地址。</p>
  <p><input type="text" name="dingtalk_auth_url" value="{{.SSO.DingTalk.AuthURL}}" placeholder="auth_url（可选）" style="width:420px"></p>
  <p><input type="text" name="dingtalk_token_url" value="{{.SSO.DingTalk.TokenURL}}" placeholder="token_url（可选）" style="width:420px"></p>
  <p><input type="text" name="dingtalk_userinfo_url" value="{{.SSO.DingTalk.UserInfoURL}}" placeholder="userinfo_url（可选）" style="width:420px"></p>
 </div>

 <div class="panel">
  <h2>飞连（Feilian） <span class="muted">通用 OIDC</span></h2>
  <p><label><input type="checkbox" name="feilian_enabled" {{if .SSO.Feilian.Enabled}}checked{{end}}> 启用</label></p>
  <p><input type="text" name="feilian_client_id" value="{{.SSO.Feilian.ClientID}}" placeholder="client_id" style="width:420px"></p>
  <p><input type="password" name="feilian_client_secret" placeholder="{{if .SSO.Feilian.ClientSecret}}已配置，留空保持不变{{else}}client_secret{{end}}" style="width:420px"></p>
  <p class="muted">飞连无内置端点，启用后必须填写以下三项。</p>
  <p><input type="text" name="feilian_auth_url" value="{{.SSO.Feilian.AuthURL}}" placeholder="auth_url（必填）" style="width:420px"></p>
  <p><input type="text" name="feilian_token_url" value="{{.SSO.Feilian.TokenURL}}" placeholder="token_url（必填）" style="width:420px"></p>
  <p><input type="text" name="feilian_userinfo_url" value="{{.SSO.Feilian.UserInfoURL}}" placeholder="userinfo_url（必填）" style="width:420px"></p>
 </div>

 <p><button type="submit">保存配置</button></p>
 <p class="muted">保存后立即生效并持久化（重启后仍有效）。启用 SSO 后，仍需在“访问控制”中将允许登录的邮箱加入白名单。</p>
</form>
{{end}}`

const contentAdmins = `
{{define "content"}}
<h2>管理员</h2>
{{if .OK}}<div class="panel" style="border-color:#2da44e"><p style="color:#2da44e;margin:0">{{.OK}}</p></div>{{end}}
{{if .Err}}<div class="panel" style="border-color:#cf222e"><p style="color:#cf222e;margin:0">{{.Err}}</p></div>{{end}}
<table>
 <tr><th>类型</th><th>账号</th><th>邮箱</th><th>创建时间</th><th>最近登录</th><th></th></tr>
 {{range .Admins}}
 <tr>
  <td>{{if eq .Provider "local"}}本地账号{{else}}<code>{{.Provider}}</code> SSO{{end}}</td>
  <td>{{.Subject}}{{if .Name}}<br><span class="muted">{{.Name}}</span>{{end}}</td>
  <td>{{if .Email}}{{.Email}}{{else}}<span class="muted">—</span>{{end}}</td>
  <td>{{ts .CreatedAt}}</td>
  <td>{{if .LastLogin}}{{ts .LastLogin}}{{else}}<span class="muted">从未</span>{{end}}</td>
  <td>
   {{if eq .ID $.CurrentID}}<span class="muted">当前账号</span>
   {{else}}
   <form class="inline" method="post" action="/admins/delete" onsubmit="return confirm('确定删除该管理员？');">
    <input type="hidden" name="id" value="{{.ID}}">
    <button type="submit">删除</button>
   </form>
   {{end}}
  </td>
 </tr>
 {{else}}
 <tr><td colspan="6" class="muted">暂无管理员。</td></tr>
 {{end}}
</table>
<div class="panel">
 <h2>新建本地管理员</h2>
 <p class="muted">本地账号是 SSO 之外的应急登录入口，无法删除最后一个。</p>
 <form method="post" action="/admins/create">
  <p><input type="text" name="username" placeholder="用户名" autocomplete="off" style="width:280px"></p>
  <p><input type="password" name="password" placeholder="密码" autocomplete="new-password" style="width:280px"></p>
  <p><button type="submit">创建</button></p>
 </form>
</div>
{{end}}`

const contentAccess = `
{{define "content"}}
<h2>访问控制（SSO 邮箱白名单）</h2>
{{if .OK}}<div class="panel" style="border-color:#2da44e"><p style="color:#2da44e;margin:0">{{.OK}}</p></div>{{end}}
{{if .Err}}<div class="panel" style="border-color:#cf222e"><p style="color:#cf222e;margin:0">{{.Err}}</p></div>{{end}}
<p class="muted">仅白名单内邮箱的 SSO 用户可登录控制台。此列表为空时，任何 SSO 用户都无法进入（fail-closed），本地管理员账号不受影响。移除邮箱会立即吊销其在线会话与管理员记录。</p>
<table>
 <tr><th>邮箱</th><th>备注</th><th>添加时间</th><th></th></tr>
 {{range .Entries}}
 <tr>
  <td>{{.Email}}</td>
  <td>{{if .Note}}{{.Note}}{{else}}<span class="muted">—</span>{{end}}</td>
  <td>{{ts .CreatedAt}}</td>
  <td>
   <form class="inline" method="post" action="/access/remove" onsubmit="return confirm('确定移除并吊销该邮箱的访问？');">
    <input type="hidden" name="email" value="{{.Email}}">
    <button type="submit">移除</button>
   </form>
  </td>
 </tr>
 {{else}}
 <tr><td colspan="4" class="muted">白名单为空，当前没有任何 SSO 用户可登录。</td></tr>
 {{end}}
</table>
<div class="panel">
 <h2>添加邮箱</h2>
 <form method="post" action="/access/allow">
  <p><input type="text" name="email" placeholder="user@example.com" style="width:320px"></p>
  <p><input type="text" name="note" placeholder="备注（可选）" style="width:320px"></p>
  <p><button type="submit">加入白名单</button></p>
 </form>
</div>
{{end}}`
