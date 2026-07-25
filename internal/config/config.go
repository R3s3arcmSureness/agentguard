// Package config loads and represents AgentGuard's runtime configuration.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Config is the top-level daemon configuration.
type Config struct {
	// ProxyAddr is the local address the interception proxy listens on.
	ProxyAddr string `json:"proxy_addr"`
	// DiscoveryInterval in seconds between process-discovery sweeps.
	DiscoveryInterval int `json:"discovery_interval"`
	// FailOpen: when a guardrail scanner errors, allow (true) or block (false).
	FailOpen bool `json:"fail_open"`
	// MaxInspectBytes caps how much of a request/response body is buffered for
	// content inspection. Bodies larger than this (or binary content types) are
	// streamed straight through without buffering, bounding memory when many
	// Agents transfer large payloads concurrently. 0 = built-in default (10MB).
	MaxInspectBytes int64 `json:"max_inspect_bytes"`

	Guardrails GuardrailsConfig `json:"guardrails"`
	Policy     PolicyConfig     `json:"policy"`
	Audit      AuditConfig      `json:"audit"`
	Sandbox    SandboxConfig    `json:"sandbox"`
	Update     UpdateConfig     `json:"update"`
	Server     ServerConfig     `json:"server"`
	Control    ControlConfig    `json:"control"`

	// Providers maps a hostname suffix to a human-readable LLM provider label.
	Providers map[string]string `json:"providers"`
}

// ServerConfig configures the central management plane (`agentguard server`):
// an admin console + REST API where operators sign in via enterprise SSO and
// manage enrolled client endpoints. It is entirely optional and off by default;
// a plain single-host deployment never runs it.
type ServerConfig struct {
	// Enabled is the master switch for the management server.
	Enabled bool `json:"enabled"`
	// ListenAddr is the address the console/API listens on (e.g. "0.0.0.0:9000").
	ListenAddr string `json:"listen_addr"`
	// BaseURL is the externally-reachable base URL of the console, used to build
	// SSO redirect URIs (e.g. "https://mgmt.example.com"). Required for SSO.
	BaseURL string `json:"base_url"`
	// DBPath is the SQLite database file for admins/sessions/clients/policies.
	// Empty = "<data dir>/server.db".
	DBPath string `json:"db_path"`
	// SessionTTLHours is how long an admin login session stays valid. 0 = 12h.
	SessionTTLHours int `json:"session_ttl_hours"`
	// SigningKey is the path to the Ed25519 private key used to sign configs
	// pushed to clients (the same key format `agentguard update-keygen` emits).
	// Empty disables signed config push.
	SigningKey string `json:"signing_key"`
	// EnrollToken is the shared secret a client must present to register. Empty
	// disables enrollment (existing clients can still heartbeat and pull).
	EnrollToken string `json:"enroll_token"`
	// SSO holds the enterprise identity providers used to authenticate admins.
	SSO SSOConfig `json:"sso"`
	// LocalAuth enables the built-in username/password admin login, used as a
	// bootstrap path (and fallback) when no SSO provider is configured.
	LocalAuth LocalAuthConfig `json:"local_auth"`
}

// LocalAuthConfig configures the built-in username/password admin login. It
// exists so an operator can sign in and manage the console before (or without)
// wiring up enterprise SSO. On first start a default admin is seeded with
// DefaultUsername/DefaultPassword; the operator is expected to change the
// password from the console afterwards.
type LocalAuthConfig struct {
	// Enabled turns on username/password login and default-admin seeding.
	Enabled bool `json:"enabled"`
	// DefaultUsername is the seeded admin's username. Empty = "admin".
	DefaultUsername string `json:"default_username"`
	// DefaultPassword is the seeded admin's initial password. Empty = "admin".
	// Only used when the admin does not already exist; changing it later has no
	// effect on an already-seeded account.
	DefaultPassword string `json:"default_password"`
}

// SSOConfig groups the supported enterprise SSO providers. Each is an OAuth2 /
// OIDC authorization-code integration; enable and fill in the ones you use.
type SSOConfig struct {
	Feishu   OAuthProvider `json:"feishu"`
	DingTalk OAuthProvider `json:"dingtalk"`
	Feilian  OAuthProvider `json:"feilian"`
}

// OAuthProvider is one OAuth2/OIDC authorization-code provider. Endpoint URLs
// may be left empty to use the built-in defaults for well-known providers
// (Feishu/DingTalk); Feilian (OIDC) requires them to be supplied.
type OAuthProvider struct {
	Enabled      bool   `json:"enabled"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	AuthURL      string `json:"auth_url"`
	TokenURL     string `json:"token_url"`
	UserInfoURL  string `json:"userinfo_url"`
}

// ControlConfig configures a client endpoint to enroll with and be managed by a
// central `agentguard server`. Off by default: a standalone daemon needs none
// of this. When enabled, the daemon periodically calls home to register, send a
// heartbeat, and pull its assigned (signed) config.
type ControlConfig struct {
	// Enabled turns on the call-home control channel.
	Enabled bool `json:"enabled"`
	// ServerURL is the management server base URL (e.g. "https://mgmt.example.com").
	ServerURL string `json:"server_url"`
	// EnrollToken authenticates this client to the server on first registration.
	EnrollToken string `json:"enroll_token"`
	// PublicKey is the base64 Ed25519 key that verifies configs pushed by the
	// server (same key distribution model as auto-update).
	PublicKey string `json:"public_key"`
	// IntervalSec between heartbeat/pull cycles. 0 = built-in default (60s).
	IntervalSec int `json:"interval_sec"`
	// ConfigPath is the local config file the server-pushed config overwrites.
	ConfigPath string `json:"config_path"`
}

// UpdateConfig controls the auto-update client, which periodically polls a
// server-hosted manifest and can apply a newer signed binary and/or config.
//
// Security model: the manifest is fetched over HTTPS, and every downloaded
// artifact must match both its SHA-256 hash and an Ed25519 signature over that
// hash, verified against PublicKey (embedded here, distributed out-of-band).
// This authenticates artifacts even if the manifest host is compromised. It
// does NOT defend against an attacker who holds the signing private key, and
// it only prevents downgrades by refusing manifests whose version is not newer
// than the running one — it cannot detect a server that withholds updates.
type UpdateConfig struct {
	// Enabled is the master switch. Off by default: auto-updating a running
	// binary is high-impact, so it must be opted into explicitly.
	Enabled bool `json:"enabled"`
	// ManifestURL is the HTTPS URL returning the JSON update manifest.
	ManifestURL string `json:"manifest_url"`
	// PublicKey is the base64-encoded Ed25519 public key (32 bytes) used to
	// verify artifact signatures. Generate a keypair with `agentguard
	// update-keygen` and paste the printed public key here.
	PublicKey string `json:"public_key"`
	// IntervalHours between update checks. 0 = built-in default (24h).
	IntervalHours int `json:"interval_hours"`
	// ApplyBinary enables replacing the running executable with a newer signed
	// build. A restart is required for the new binary to take effect.
	ApplyBinary bool `json:"apply_binary"`
	// ApplyConfig enables overwriting ConfigPath with a newer signed config.
	ApplyConfig bool `json:"apply_config"`
	// ConfigPath is the config file to overwrite when ApplyConfig is set. Empty
	// disables config updates even if ApplyConfig is true (nothing to write).
	ConfigPath string `json:"config_path"`
}

// GuardrailsConfig controls content protection.
type GuardrailsConfig struct {
	Enabled         bool `json:"enabled"`
	DetectPII       bool `json:"detect_pii"`
	DetectSecrets   bool `json:"detect_secrets"`
	DetectInjection bool `json:"detect_injection"`
	// OnSecret / OnPII / OnInjection are actions: "allow" | "redact" | "block".
	OnSecret    string `json:"on_secret"`
	OnPII       string `json:"on_pii"`
	OnInjection string `json:"on_injection"`
	// Reversible turns "redact" actions into reversible tokenization: sensitive
	// spans are replaced with stable vault tokens on the way out and restored
	// from the local SQLite vault when the LLM response echoes them back. When
	// false, redaction uses an irreversible "[REDACTED:category]" placeholder.
	Reversible bool `json:"reversible"`

	// ScanFiles enables request-direction inspection of file/image attachments
	// (base64 in JSON, multipart uploads, or a raw file body). Text-like files
	// are scanned directly; images are OCR'd via OCRCommand; other binaries are
	// rendered to an image via FileConverter (only when configured) then OCR'd.
	ScanFiles bool `json:"scan_files"`
	// OCRCommand is the local OCR executable used to extract text from images
	// (default "tesseract"). It is invoked as `<cmd> <imagefile> stdout`. When
	// the binary is absent, image content is treated as un-inspectable and the
	// image itself never leaves the host.
	OCRCommand string `json:"ocr_command"`
	// FileConverter optionally renders non-text, non-image files (PDF/DOCX/…)
	// to a PNG image for OCR. Empty = disabled (such files are un-inspectable).
	// The command receives the input file path as its final argument and must
	// write a PNG image to stdout, e.g. "pdftoppm -png -r 150 -singlefile".
	FileConverter string `json:"file_converter"`
	// OnFileSensitive is the action when a file/image's extracted text triggers
	// a finding: "allow" | "block" (default "block"). Because sensitive spans
	// cannot be masked inside an image or opaque file, "redact" is treated as
	// "block".
	OnFileSensitive string `json:"on_file_sensitive"`
	// OnUninspectable is the fail-closed action for attachments that cannot be
	// inspected (OCR unavailable/failed, unrecognized binary with no converter):
	// "allow" | "block" (default "block").
	OnUninspectable string `json:"on_uninspectable"`
}

// PolicyRule is one authorization rule evaluated top-to-bottom.
type PolicyRule struct {
	Name     string `json:"name"`
	Process  string `json:"process"`  // glob on process label/name, "*" = any
	Endpoint string `json:"endpoint"` // glob on endpoint host, "*" = any
	Tool     string `json:"tool"`     // glob on tool name, "*" = any
	Effect   string `json:"effect"`   // "allow" | "deny"
}

// PolicyConfig holds ordered rules and a default effect.
type PolicyConfig struct {
	Enabled       bool         `json:"enabled"`
	DefaultEffect string       `json:"default_effect"` // "allow" | "deny"
	Rules         []PolicyRule `json:"rules"`
}

// AuditConfig controls the event log sink.
type AuditConfig struct {
	Enabled bool   `json:"enabled"`
	File    string `json:"file"`    // path; empty = stdout
	Console bool   `json:"console"` // also mirror events to stderr
}

// SandboxConfig controls tool/code execution isolation.
type SandboxConfig struct {
	Enabled     bool     `json:"enabled"`
	WorkDir     string   `json:"work_dir"`
	TimeoutSec  int      `json:"timeout_sec"`
	AllowedCmds []string `json:"allowed_cmds"`
}

// Default returns a sensible built-in configuration.
func Default() *Config {
	return &Config{
		ProxyAddr:         "127.0.0.1:8899",
		DiscoveryInterval: 5,
		FailOpen:          false,
		MaxInspectBytes:   10 << 20,
		Guardrails: GuardrailsConfig{
			Enabled:         true,
			DetectPII:       true,
			DetectSecrets:   true,
			DetectInjection: true,
			OnSecret:        "block",
			OnPII:           "redact",
			OnInjection:     "block",
			Reversible:      true,
			ScanFiles:       true,
			OCRCommand:      "tesseract",
			FileConverter:   "",
			OnFileSensitive: "block",
			OnUninspectable: "block",
		},
		Policy: PolicyConfig{
			Enabled:       true,
			DefaultEffect: "allow",
			Rules:         nil,
		},
		Audit: AuditConfig{
			Enabled: true,
			File:    "",
			Console: true,
		},
		Sandbox: SandboxConfig{
			Enabled:     true,
			TimeoutSec:  30,
			AllowedCmds: []string{},
		},
		Update: UpdateConfig{
			Enabled:       false,
			IntervalHours: 24,
			ApplyBinary:   true,
			ApplyConfig:   true,
		},
		Server: ServerConfig{
			Enabled:         false,
			ListenAddr:      "0.0.0.0:9000",
			SessionTTLHours: 12,
			LocalAuth: LocalAuthConfig{
				Enabled:         true,
				DefaultUsername: "admin",
				DefaultPassword: "admin",
			},
		},
		Control: ControlConfig{
			Enabled:     false,
			IntervalSec: 60,
		},
		Providers: map[string]string{
			"api.openai.com":                    "OpenAI",
			"api.anthropic.com":                 "Anthropic",
			"volces.com":                        "Volcengine Ark",
			"ark.cn-beijing.volces.com":         "Volcengine Ark",
			"generativelanguage.googleapis.com": "Google Gemini",
			"api.deepseek.com":                  "DeepSeek",
			"dashscope.aliyuncs.com":            "Aliyun DashScope",
			"127.0.0.1:11434":                   "Ollama (local)",
			"localhost:11434":                   "Ollama (local)",
		},
	}
}

// Load reads a JSON config file, falling back to Default for any unset fields.
// An empty path returns Default().
func Load(path string) (*Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate checks the configuration for obviously-invalid values so that a
// typo in a config file fails fast instead of silently misbehaving at runtime.
func (c *Config) Validate() error {
	if c.ProxyAddr == "" {
		return fmt.Errorf("config: proxy_addr must not be empty")
	}
	if !validAction(c.Guardrails.OnSecret) {
		return fmt.Errorf("config: guardrails.on_secret %q must be allow|redact|block", c.Guardrails.OnSecret)
	}
	if !validAction(c.Guardrails.OnPII) {
		return fmt.Errorf("config: guardrails.on_pii %q must be allow|redact|block", c.Guardrails.OnPII)
	}
	if !validAction(c.Guardrails.OnInjection) {
		return fmt.Errorf("config: guardrails.on_injection %q must be allow|redact|block", c.Guardrails.OnInjection)
	}
	if !validAction(c.Guardrails.OnFileSensitive) {
		return fmt.Errorf("config: guardrails.on_file_sensitive %q must be allow|block", c.Guardrails.OnFileSensitive)
	}
	if !validAction(c.Guardrails.OnUninspectable) {
		return fmt.Errorf("config: guardrails.on_uninspectable %q must be allow|block", c.Guardrails.OnUninspectable)
	}
	if e := strings.ToLower(c.Policy.DefaultEffect); e != "allow" && e != "deny" {
		return fmt.Errorf("config: policy.default_effect %q must be allow|deny", c.Policy.DefaultEffect)
	}
	for i, r := range c.Policy.Rules {
		if e := strings.ToLower(r.Effect); e != "allow" && e != "deny" {
			return fmt.Errorf("config: policy.rules[%d] (%s) effect %q must be allow|deny", i, r.Name, r.Effect)
		}
	}
	if c.Sandbox.TimeoutSec < 0 {
		return fmt.Errorf("config: sandbox.timeout_sec must be >= 0")
	}
	if c.MaxInspectBytes < 0 {
		return fmt.Errorf("config: max_inspect_bytes must be >= 0")
	}
	if c.Update.Enabled {
		if c.Update.ManifestURL == "" {
			return fmt.Errorf("config: update.manifest_url must not be empty when update.enabled")
		}
		if c.Update.PublicKey == "" {
			return fmt.Errorf("config: update.public_key must not be empty when update.enabled")
		}
		if c.Update.IntervalHours < 0 {
			return fmt.Errorf("config: update.interval_hours must be >= 0")
		}
	}
	if c.Server.Enabled {
		if c.Server.ListenAddr == "" {
			return fmt.Errorf("config: server.listen_addr must not be empty when server.enabled")
		}
		if c.Server.SessionTTLHours < 0 {
			return fmt.Errorf("config: server.session_ttl_hours must be >= 0")
		}
		for name, p := range map[string]OAuthProvider{
			"feishu": c.Server.SSO.Feishu, "dingtalk": c.Server.SSO.DingTalk, "feilian": c.Server.SSO.Feilian,
		} {
			if p.Enabled && (p.ClientID == "" || p.ClientSecret == "") {
				return fmt.Errorf("config: server.sso.%s requires client_id and client_secret when enabled", name)
			}
		}
	}
	if c.Control.Enabled {
		if c.Control.ServerURL == "" {
			return fmt.Errorf("config: control.server_url must not be empty when control.enabled")
		}
		if c.Control.IntervalSec < 0 {
			return fmt.Errorf("config: control.interval_sec must be >= 0")
		}
	}
	return nil
}

func validAction(a string) bool {
	switch strings.ToLower(a) {
	case "allow", "redact", "block":
		return true
	}
	return false
}
