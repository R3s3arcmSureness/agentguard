//go:build windows

package sandbox

import "os"

// safePath returns a minimal PATH for sandboxed commands on Windows.
func safePath() string {
	if sr := os.Getenv("SystemRoot"); sr != "" {
		return sr + `\System32;` + sr
	}
	return `C:\Windows\System32;C:\Windows`
}
