// Package discovery finds running AI IDE / Agent processes on the host so the
// daemon knows which processes are in scope for runtime protection.
//
// It is a pure-stdlib, cross-platform userspace scanner: it shells out to the
// platform's native process-listing command (tasklist/wmic on Windows, ps on
// Unix). This deliberately avoids kernel-level hooks (Windows minifilter,
// Linux eBPF, macOS EndpointSecurity), which require signing/entitlements and
// cannot be built portably here.
package discovery

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentguard/internal/core"
)

// Signature matches a process by a substring of its executable name.
type Signature struct {
	Match string // lowercased substring to find in the process name
	Kind  string // "ide" | "agent-runtime" | "local-model"
	Label string // human-readable product name
}

// DefaultSignatures is the built-in catalog of known AI IDE / Agent processes.
// Longer / more specific signatures are listed before shorter substrings so a
// process like "codex" is not misclassified as "code".
var DefaultSignatures = []Signature{
	// IDEs
	{"cursor", "ide", "Cursor"},
	{"trae", "ide", "Trae"},
	{"windsurf", "ide", "Windsurf"},
	{"zed", "ide", "Zed"},
	{"pycharm", "ide", "PyCharm"},
	{"idea", "ide", "IntelliJ IDEA"},
	{"pearai", "ide", "PearAI"},
	{"warp", "ide", "Warp"},
	{"codex", "agent-runtime", "OpenAI Codex CLI"}, // must precede "code"
	{"code", "ide", "VS Code"},                     // Copilot / Continue / Cline host
	// Agent runtimes
	{"claude", "agent-runtime", "Claude Code"},
	{"aider", "agent-runtime", "Aider"},
	{"cline", "agent-runtime", "Cline"},
	{"continue", "agent-runtime", "Continue"},
	{"goose", "agent-runtime", "Goose"},
	{"gemini", "agent-runtime", "Gemini CLI"},
	{"cody", "agent-runtime", "Cody"},
	{"tabnine", "agent-runtime", "Tabnine"},
	{"amazon-q", "agent-runtime", "Amazon Q"},
	{"q-developer", "agent-runtime", "Amazon Q Developer"},
	{"openhands", "agent-runtime", "OpenHands"},
	{"autogpt", "agent-runtime", "AutoGPT"},
	{"crewai", "agent-runtime", "CrewAI"},
	{"blackbox", "agent-runtime", "Blackbox AI"},
	// Local models
	{"ollama", "local-model", "Ollama"},
	{"lmstudio", "local-model", "LM Studio"},
	{"llama", "local-model", "llama.cpp"},
	{"jan", "local-model", "Jan"},
	{"gpt4all", "local-model", "GPT4All"},
}

type procInfo struct {
	pid  int32
	ppid int32
	name string
}

// Registry tracks the set of currently-managed processes across sweeps and
// keeps the last full process table so socket-owning child helpers can be
// attributed to their managed ancestor (e.g. a node.exe spawned by an IDE).
type Registry struct {
	mu    sync.RWMutex
	sigs  []Signature
	seen  map[int32]*core.ManagedProcess
	table map[int32]procInfo // last full sweep: pid -> {ppid,name}
}

// NewRegistry builds a Registry with the given signatures (nil = defaults).
func NewRegistry(sigs []Signature) *Registry {
	if sigs == nil {
		sigs = DefaultSignatures
	}
	return &Registry{
		sigs:  sigs,
		seen:  make(map[int32]*core.ManagedProcess),
		table: make(map[int32]procInfo),
	}
}

// Sweep re-lists processes and updates the managed set + full process table. It
// returns newly discovered managed processes since the previous sweep.
func (r *Registry) Sweep() ([]*core.ManagedProcess, error) {
	procs, err := listProcesses()
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	table := make(map[int32]procInfo, len(procs))
	alive := make(map[int32]bool, len(procs))
	var fresh []*core.ManagedProcess
	for _, p := range procs {
		table[p.pid] = p
		alive[p.pid] = true
		if _, ok := r.seen[p.pid]; ok {
			continue
		}
		if sig, matched := r.classify(p.name); matched {
			mp := &core.ManagedProcess{
				PID:       p.pid,
				Name:      p.name,
				Kind:      sig.Kind,
				Label:     sig.Label,
				FirstSeen: time.Now(),
			}
			r.seen[p.pid] = mp
			fresh = append(fresh, mp)
		}
	}
	r.table = table
	// Reap dead PIDs.
	for pid := range r.seen {
		if !alive[pid] {
			delete(r.seen, pid)
		}
	}
	return fresh, nil
}

// Managed returns a snapshot of all currently-managed processes.
func (r *Registry) Managed() []*core.ManagedProcess {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*core.ManagedProcess, 0, len(r.seen))
	for _, mp := range r.seen {
		out = append(out, mp)
	}
	return out
}

// ManagedByPID returns the managed process whose PID exactly matches, or nil.
// Unlike Resolve it does NOT walk the ancestor chain: control actions (kill,
// isolate) must target the managed process itself, never an unrelated ancestor.
func (r *Registry) ManagedByPID(pid int32) *core.ManagedProcess {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.seen[pid]
}

// Resolve maps a PID (typically the OS socket owner) to a managed process. It
// checks the PID directly, then walks the parent chain so a helper process
// spawned by a managed IDE/Agent still attributes to that IDE/Agent. Returns
// nil when neither the PID nor any ancestor is managed.
func (r *Registry) Resolve(pid int32) *core.ManagedProcess {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cur := pid
	for depth := 0; depth < 24 && cur > 0; depth++ {
		if mp, ok := r.seen[cur]; ok {
			return mp
		}
		p, ok := r.table[cur]
		if !ok || p.ppid == cur {
			break
		}
		cur = p.ppid
	}
	return nil
}

func (r *Registry) classify(name string) (Signature, bool) {
	n := strings.ToLower(name)
	for _, s := range r.sigs {
		if strings.Contains(n, s.Match) {
			return s, true
		}
	}
	return Signature{}, false
}

// listProcesses returns all running processes using the platform's native tool.
func listProcesses() ([]procInfo, error) {
	if runtime.GOOS == "windows" {
		return listWindows()
	}
	return listUnix()
}

// listWindows collects processes with parent PIDs via `wmic`, falling back to
// `tasklist` (no ppid) when wmic is unavailable (removed on some Win11 builds).
func listWindows() ([]procInfo, error) {
	if procs, err := listWindowsWMIC(); err == nil && len(procs) > 0 {
		return procs, nil
	}
	return listWindowsTasklist()
}

// listWindowsWMIC parses `wmic process get Name,ParentProcessId,ProcessId /format:csv`.
// CSV columns: Node,Name,ParentProcessId,ProcessId.
func listWindowsWMIC() ([]procInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	wmic, err := systemBinary("wmic.exe")
	if err != nil {
		return nil, err
	}
	out, err := exec.CommandContext(ctx, wmic, "process", "get", "Name,ParentProcessId,ProcessId", "/format:csv").Output()
	if err != nil {
		return nil, err
	}
	var procs []procInfo
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Node,") {
			continue
		}
		f := strings.Split(line, ",")
		if len(f) < 4 {
			continue
		}
		name := strings.TrimSpace(f[len(f)-3])
		ppid, err1 := strconv.Atoi(strings.TrimSpace(f[len(f)-2]))
		pid, err2 := strconv.Atoi(strings.TrimSpace(f[len(f)-1]))
		if err1 != nil || err2 != nil {
			continue
		}
		procs = append(procs, procInfo{pid: int32(pid), ppid: int32(ppid), name: name})
	}
	return procs, nil
}

// listWindowsTasklist parses `tasklist /fo csv /nh` (no parent PID available).
func listWindowsTasklist() ([]procInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tasklist, err := systemBinary("tasklist.exe")
	if err != nil {
		return nil, err
	}
	out, err := exec.CommandContext(ctx, tasklist, "/fo", "csv", "/nh").Output()
	if err != nil {
		return nil, err
	}
	var procs []procInfo
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := splitCSV(line)
		if len(fields) < 2 {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(fields[1]))
		if err != nil {
			continue
		}
		procs = append(procs, procInfo{pid: int32(pid), name: strings.TrimSpace(fields[0])})
	}
	return procs, nil
}

// listUnix parses `ps -axo pid=,ppid=,comm=`.
func listUnix() ([]procInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ps, err := lookSystem("ps", "/bin/ps", "/usr/bin/ps")
	if err != nil {
		return nil, err
	}
	out, err := exec.CommandContext(ctx, ps, "-axo", "pid=,ppid=,comm=").Output()
	if err != nil {
		return nil, err
	}
	var procs []procInfo
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		ppid, err2 := strconv.Atoi(fields[1])
		if err1 != nil || err2 != nil {
			continue
		}
		name := strings.Join(fields[2:], " ")
		if idx := strings.LastIndexByte(name, '/'); idx >= 0 {
			name = name[idx+1:]
		}
		procs = append(procs, procInfo{pid: int32(pid), ppid: int32(ppid), name: name})
	}
	return procs, nil
}

// systemBinary returns the absolute path to a Windows system binary under
// %SystemRoot%\System32, falling back to the well-known C:\Windows path. This
// avoids trusting a user-writable PATH for process-enumeration tools.
func systemBinary(name string) (string, error) {
	if sr := os.Getenv("SystemRoot"); sr != "" {
		p := filepath.Join(sr, "System32", name)
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	p := filepath.Join(`C:\Windows\System32`, name)
	if _, err := os.Stat(p); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("system binary %q not found", name)
}

// lookSystem resolves an executable by checking well-known absolute paths
// first, falling back to exec.LookPath only when none are present.
func lookSystem(name string, candidates ...string) (string, error) {
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c, nil
		}
	}
	return exec.LookPath(name)
}

// splitCSV splits a single tasklist CSV line where every field is quoted.
func splitCSV(line string) []string {
	var fields []string
	var cur strings.Builder
	inQuote := false
	for _, r := range line {
		switch {
		case r == '"':
			inQuote = !inQuote
		case r == ',' && !inQuote:
			fields = append(fields, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	fields = append(fields, cur.String())
	return fields
}
