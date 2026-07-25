//go:build !windows

package sandbox

// safePath returns a minimal PATH for sandboxed commands on Unix-like systems.
func safePath() string {
	return "/usr/local/bin:/usr/bin:/bin"
}
