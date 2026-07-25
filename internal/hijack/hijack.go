// Package hijack implements per-process traffic redirection: instead of setting
// a machine-wide proxy, AgentGuard launches a specific AI IDE / Agent process
// with proxy environment variables injected, so ONLY that process (and the
// children it spawns) route their HTTP(S)/LLM traffic through the local
// interception proxy. Other processes on the host are unaffected.
//
// This is a pure-userspace, cross-platform mechanism: it relies on the widely
// honored HTTP_PROXY/HTTPS_PROXY convention plus per-runtime CA-trust variables
// (Node/Electron, Python, curl, git) so the launched client also trusts the
// AgentGuard MITM CA. It requires no kernel hooks or elevated privileges.
package hijack

import (
	"os"
	"os/exec"
	"strings"
)

// ProxyEnv returns the environment variable assignments (KEY=VALUE) that route a
// child process's traffic through the proxy at proxyAddr and make common
// runtimes trust the AgentGuard MITM CA at caCertPath. When caCertPath is empty
// the CA-trust variables are omitted (e.g. plain-HTTP-only interception).
func ProxyEnv(proxyAddr, caCertPath string) []string {
	proxyURL := "http://" + proxyAddr
	env := []string{
		"HTTP_PROXY=" + proxyURL,
		"HTTPS_PROXY=" + proxyURL,
		"http_proxy=" + proxyURL,
		"https_proxy=" + proxyURL,
		"ALL_PROXY=" + proxyURL,
		"all_proxy=" + proxyURL,
	}
	if caCertPath != "" {
		env = append(env,
			"NODE_EXTRA_CA_CERTS="+caCertPath, // Node/Electron IDEs: VS Code, Cursor, Trae, Windsurf
			"REQUESTS_CA_BUNDLE="+caCertPath,  // Python requests: aider & many agents
			"SSL_CERT_FILE="+caCertPath,       // OpenSSL / Go clients honoring SSL_CERT_FILE
			"CURL_CA_BUNDLE="+caCertPath,      // curl
			"GIT_SSL_CAINFO="+caCertPath,      // git over HTTPS
		)
	}
	return env
}

// Command builds an *exec.Cmd for name+args whose environment is the current
// environment plus the injected proxy variables. Proxy variables override any
// existing values so the child is definitely routed through AgentGuard.
// Callers decide whether to wire stdio, Start (detached) or Run (wait).
func Command(proxyAddr, caCertPath, name string, args []string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.Env = mergeEnv(os.Environ(), ProxyEnv(proxyAddr, caCertPath))
	return c
}

// mergeEnv overlays overrides on top of base, preserving the order of base
// entries and appending any override keys that were not already present.
func mergeEnv(base, overrides []string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	seen := make(map[string]bool, len(overrides))
	for _, e := range overrides {
		if i := strings.IndexByte(e, '='); i >= 0 {
			seen[strings.ToLower(e[:i])] = true
		}
	}
	for _, e := range base {
		key := ""
		if i := strings.IndexByte(e, '='); i >= 0 {
			key = strings.ToLower(e[:i])
		}
		if seen[key] {
			continue
		}
		out = append(out, e)
	}
	out = append(out, overrides...)
	return out
}
