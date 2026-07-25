package proxy

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// attribCache snapshots the OS TCP connection table (client source port ->
// owning PID) for a short TTL. Probing the table (netstat/lsof) is expensive
// and every probe already returns the WHOLE table, so we snapshot it once per
// TTL and answer all port lookups from memory. Concurrent refreshes are
// single-flighted: when many Agent processes run at once and burst requests
// through the proxy, this triggers at most one probe per TTL instead of one
// subprocess per intercepted request.
type attribCache struct {
	ttl time.Duration

	mu   sync.RWMutex     // guards snap + exp
	snap map[string]int32 // port -> pid
	exp  time.Time

	refresh sync.Mutex // serializes table probes (single-flight)
}

func newAttribCache(ttl time.Duration) *attribCache {
	return &attribCache{ttl: ttl, snap: map[string]int32{}}
}

// lookup returns the PID owning the connection with the given client source
// port, using the cached table snapshot and refreshing it at most once per TTL.
func (c *attribCache) lookup(port string) (int32, bool) {
	c.mu.RLock()
	if time.Now().Before(c.exp) {
		pid, ok := c.snap[port]
		c.mu.RUnlock()
		return pid, ok
	}
	c.mu.RUnlock()

	c.refreshTable()

	c.mu.RLock()
	pid, ok := c.snap[port]
	c.mu.RUnlock()
	return pid, ok
}

// refreshTable re-probes the whole connection table if the snapshot is stale.
// The refresh mutex collapses a burst of concurrent misses into a single probe.
func (c *attribCache) refreshTable() {
	c.refresh.Lock()
	defer c.refresh.Unlock()

	// Another goroutine may have refreshed while we waited for the lock.
	c.mu.RLock()
	fresh := time.Now().Before(c.exp)
	c.mu.RUnlock()
	if fresh {
		return
	}

	snap, err := ownerTable()

	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		// Keep the previous snapshot but back off for a full TTL so a failing
		// OS probe is not hammered on every request. Attribution is advisory,
		// never load-bearing for correctness.
		c.exp = time.Now().Add(c.ttl)
		return
	}
	c.snap = snap
	c.exp = time.Now().Add(c.ttl)
}

// ownerTable best-effort snapshots the whole TCP table as a client-source-port
// -> PID map in a single OS probe. Returns an error on probe failure; a nil map
// is never returned alongside a nil error.
func ownerTable() (map[string]int32, error) {
	switch runtime.GOOS {
	case "windows":
		netstat, err := systemNetstat()
		if err != nil {
			return nil, err
		}
		out, err := exec.Command(netstat, "-ano", "-p", "tcp").Output()
		if err != nil {
			return nil, err
		}
		return parseNetstat(out), nil
	case "linux":
		// Prefer /proc: no external binary, works in minimal containers that
		// ship without lsof. Fall back to lsof only if /proc yields nothing.
		if m, err := ownerTableProc(); err == nil && len(m) > 0 {
			return m, nil
		}
		return lsofTable()
	default: // darwin and other Unix
		return lsofTable()
	}
}

// lsofTable snapshots the TCP table via lsof (macOS / Unix fallback).
func lsofTable() (map[string]int32, error) {
	bin, err := lookSystem("lsof", "/usr/sbin/lsof", "/usr/bin/lsof", "/bin/lsof", "/sbin/lsof")
	if err != nil {
		return nil, err
	}
	out, err := exec.Command(bin, "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-Fpn").Output()
	if err != nil {
		return nil, err
	}
	return parseLsof(out), nil
}

// systemNetstat returns the absolute path to Windows netstat.exe, avoiding
// PATH-shadowing of the system binary.
func systemNetstat() (string, error) {
	if sr := os.Getenv("SystemRoot"); sr != "" {
		p := filepath.Join(sr, "System32", "netstat.exe")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	p := `C:\Windows\System32\netstat.exe`
	if _, err := os.Stat(p); err == nil {
		return p, nil
	}
	return "", errors.New("netstat.exe not found")
}

// lookSystem resolves an executable by checking well-known absolute paths
// first, falling back to exec.LookPath only when none are present. This avoids
// trusting a user-writable PATH for system binaries.
func lookSystem(name string, candidates ...string) (string, error) {
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c, nil
		}
	}
	return exec.LookPath(name)
}

// ownerTableProc snapshots the TCP table on Linux by reading /proc directly:
// /proc/net/tcp{,6} maps socket inode -> local port, and /proc/<pid>/fd/*
// symlinks of the form "socket:[<inode>]" map inode -> owning PID. This needs
// no external binary and only sees sockets the daemon's user may inspect
// (sufficient for user-launched IDE/Agent processes).
func ownerTableProc() (map[string]int32, error) {
	inodePort := make(map[string]string)
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		parseProcNet(data, inodePort)
	}
	if len(inodePort) == 0 {
		return nil, errors.New("proc: no tcp sockets readable")
	}

	res := make(map[string]int32)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue // not a pid directory
		}
		fdDir := filepath.Join("/proc", e.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue // process gone or not permitted
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
			if port, ok := inodePort[inode]; ok {
				res[port] = int32(pid)
			}
		}
	}
	return res, nil
}

// parseProcNet parses a /proc/net/tcp{,6} table, filling inode -> local-port
// (decimal string). The local address column is "HEXIP:HEXPORT" and the socket
// inode is the 10th whitespace-separated field.
func parseProcNet(data []byte, out map[string]string) {
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if i == 0 {
			continue // header row
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		local := fields[1]
		colon := strings.LastIndexByte(local, ':')
		if colon < 0 {
			continue
		}
		port, err := strconv.ParseInt(local[colon+1:], 16, 32)
		if err != nil {
			continue
		}
		inode := fields[9]
		if inode == "0" {
			continue // no owning socket (e.g. TIME_WAIT)
		}
		out[inode] = strconv.Itoa(int(port))
	}
}

// parseNetstat parses `netstat -ano -p tcp` output into a local-port -> PID map.
// Columns: Proto, LocalAddress, ForeignAddress, State, PID.
func parseNetstat(out []byte) map[string]int32 {
	m := make(map[string]int32)
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || !strings.HasPrefix(fields[0], "TCP") {
			continue
		}
		local := fields[1]
		i := strings.LastIndexByte(local, ':')
		if i < 0 {
			continue
		}
		port := local[i+1:]
		pid, err := strconv.Atoi(fields[len(fields)-1])
		if err != nil {
			continue
		}
		m[port] = int32(pid)
	}
	return m
}

// parseLsof parses `lsof -Fpn` output into a local-port -> PID map. lsof emits a
// `p<pid>` line followed by `n<localaddr>-><remoteaddr>` lines for that PID.
func parseLsof(out []byte) map[string]int32 {
	m := make(map[string]int32)
	var pid int32
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" {
			continue
		}
		switch line[0] {
		case 'p':
			if v, err := strconv.Atoi(line[1:]); err == nil {
				pid = int32(v)
			}
		case 'n':
			addr := line[1:]
			if j := strings.Index(addr, "->"); j >= 0 {
				addr = addr[:j] // keep the local side only
			}
			if i := strings.LastIndexByte(addr, ':'); i >= 0 && pid > 0 {
				m[addr[i+1:]] = pid
			}
		}
	}
	return m
}
