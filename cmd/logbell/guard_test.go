package main

// Two safeguards for long runs (written before the implementation):
//  1. Alert-log rate limiting: in an alert storm stdout (journal / log file) must not be flooded. The first N per minute print individually,
//     the rest are only counted, with a summary line at window end ("M more omitted"); alerts themselves are stored and notified as usual - limiting only affects this log line.
//  2. Soft memory limit: when GOMEMLIMIT is unset, set one automatically at 70% of machine/container memory; when set, respect the user's. The soft limit only makes GC more eager,
//     never kills the process; if memory info cannot be read, set nothing.

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestLogLimiterCapsAndSummarises(t *testing.T) {
	var out []string
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	l := newLogLimiter(3, time.Minute, func(s string) { out = append(out, s) }, func() time.Time { return now })
	for i := 0; i < 10; i++ {
		l.Printf("ALERT %d", i)
	}
	if len(out) != 3 || out[2] != "ALERT 2" {
		t.Fatalf("only the first 3 in the window should print individually: %v", out)
	}
	now = now.Add(61 * time.Second)
	l.Printf("ALERT next")
	if len(out) != 5 || !strings.Contains(out[3], "7") || !strings.Contains(out[3], "omitted") || out[4] != "ALERT next" {
		t.Fatalf("new window should first add an 'omitted 7' summary, then keep printing: %v", out)
	}
	// another window passes with nothing omitted in the previous one: no summary line
	now = now.Add(61 * time.Second)
	l.Printf("ALERT again")
	if len(out) != 6 || out[5] != "ALERT again" {
		t.Fatalf("no summary line when nothing was omitted: %v", out)
	}
}

func TestLogLimiterSummaryWithoutNextMessage(t *testing.T) {
	var out []string
	now := time.Now()
	l := newLogLimiter(1, time.Minute, func(s string) { out = append(out, s) }, func() time.Time { return now })
	l.Printf("a")
	l.Printf("b")
	l.Printf("c")
	now = now.Add(2 * time.Minute)
	l.Flush() // timer calls this when the storm stops with no next line
	if len(out) != 2 || !strings.Contains(out[1], "2") {
		t.Fatalf("Flush should emit the summary: %v", out)
	}
	l.Flush()
	if len(out) != 2 {
		t.Fatalf("summary sent only once: %v", out)
	}
}

func TestMemLimitFromSystem(t *testing.T) {
	file := func(m map[string]string) func(string) ([]byte, error) {
		return func(p string) ([]byte, error) {
			if v, ok := m[p]; ok {
				return []byte(v), nil
			}
			return nil, fmt.Errorf("no such file")
		}
	}
	const gb = 1 << 30
	cases := []struct {
		name string
		env  string
		fs   map[string]string
		want int64
	}{
		{"user set GOMEMLIMIT: leave it", "2GiB", map[string]string{"/proc/meminfo": "MemTotal: 16777216 kB\n"}, 0},
		{"physical memory 16GB -> 70%", "", map[string]string{"/proc/meminfo": "MemTotal:       16777216 kB\nMemFree: 1 kB\n"}, 16 * gb * 7 / 10},
		{"container limit 2GB smaller than physical -> use container's", "", map[string]string{"/proc/meminfo": "MemTotal: 16777216 kB\n", "/sys/fs/cgroup/memory.max": "2147483648\n"}, 2 * gb * 7 / 10},
		{"container unlimited (max) -> use physical memory", "", map[string]string{"/proc/meminfo": "MemTotal: 4194304 kB\n", "/sys/fs/cgroup/memory.max": "max\n"}, 4 * gb * 7 / 10},
		{"cgroup v1", "", map[string]string{"/proc/meminfo": "MemTotal: 16777216 kB\n", "/sys/fs/cgroup/memory/memory.limit_in_bytes": "1073741824\n"}, 1 * gb * 7 / 10},
		{"tiny memory still gets the 256MB floor", "", map[string]string{"/proc/meminfo": "MemTotal: 262144 kB\n"}, 256 << 20},
		{"memory info unreadable -> set nothing", "", map[string]string{}, 0},
	}
	for _, c := range cases {
		if got := defaultMemLimit(c.env, file(c.fs)); got != c.want {
			t.Errorf("%s: got %d want %d", c.name, got, c.want)
		}
	}
}
