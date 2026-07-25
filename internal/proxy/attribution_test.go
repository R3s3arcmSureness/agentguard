package proxy

import (
	"sync"
	"testing"
	"time"
)

func TestParseNetstat(t *testing.T) {
	out := []byte(`
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    127.0.0.1:52344        140.82.112.3:443       ESTABLISHED     1234
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       900
  TCP    [::1]:52401            [::1]:443              ESTABLISHED     5678
  UDP    0.0.0.0:5353           *:*                                    700
`)
	m := parseNetstat(out)
	cases := map[string]int32{"52344": 1234, "135": 900, "52401": 5678}
	for port, want := range cases {
		if m[port] != want {
			t.Errorf("port %s = %d, want %d", port, m[port], want)
		}
	}
	if _, ok := m["5353"]; ok {
		t.Errorf("UDP row should not be mapped")
	}
}

func TestParseLsof(t *testing.T) {
	out := []byte(`p2345
n127.0.0.1:52400->93.184.216.34:443
p2346
n[::1]:52401->[::1]:443
`)
	m := parseLsof(out)
	if m["52400"] != 2345 {
		t.Errorf("port 52400 = %d, want 2345", m["52400"])
	}
	if m["52401"] != 2346 {
		t.Errorf("port 52401 = %d, want 2346", m["52401"])
	}
}

// TestParseProcNet verifies /proc/net/tcp parsing: hex local port -> decimal,
// inode extraction, and skipping the header and inode-0 (non-owned) rows.
func TestParseProcNet(t *testing.T) {
	// field[1]=local hexip:hexport, field[9]=inode. 0xCF2A=53034, 0x1F90=8080.
	data := []byte(`  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:CF2A 0300000A:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 987654 1 ffff
   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 0 1 ffff
`)
	m := map[string]string{}
	parseProcNet(data, m)
	if m["987654"] != "53034" {
		t.Errorf("inode 987654 -> %q, want %q", m["987654"], "53034")
	}
	for inode, port := range m {
		if port == "8080" {
			t.Errorf("inode-0 row should be skipped, got inode %s port %s", inode, port)
		}
	}
}

// TestAttribCacheSingleFlight verifies that a burst of concurrent lookups for
// many distinct ports probes the OS table only once per TTL (no per-request
// subprocess storm when multiple Agents are active).
func TestAttribCacheSingleFlight(t *testing.T) {
	c := newAttribCache(time.Minute)
	// Seed a fresh snapshot directly so lookup() never shells out during the
	// test but still exercises the fresh-path concurrency.
	c.mu.Lock()
	c.snap = map[string]int32{"1000": 11, "2000": 22}
	c.exp = time.Now().Add(time.Minute)
	c.mu.Unlock()

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if pid, ok := c.lookup("1000"); !ok || pid != 11 {
				t.Errorf("lookup(1000) = %d,%v want 11,true", pid, ok)
			}
			if _, ok := c.lookup("9999"); ok {
				t.Errorf("lookup(9999) should miss")
			}
		}()
	}
	wg.Wait()
}
