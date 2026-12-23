package main

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

// logLimiter rate-limits frequent log lines: the first max in each window print as usual, the rest are only counted, and at window end a summary line reports "N more omitted".
// Used for alert logs: in an alert storm every alert is still stored and notified as usual; only the per-alert line to stdout stops,
// so systemd / journal / log files are not flooded.
type logLimiter struct {
	mu         sync.Mutex
	max        int
	window     time.Duration
	emit       func(string)
	now        func() time.Time
	start      time.Time
	count      int
	suppressed int
}

func newLogLimiter(max int, window time.Duration, emit func(string), now func() time.Time) *logLimiter {
	return &logLimiter{max: max, window: window, emit: emit, now: now}
}

// roll closes out a window (adding a summary line if any were omitted) and opens a new one. Caller holds the lock.
func (l *logLimiter) roll(t time.Time) {
	if l.start.IsZero() || t.Sub(l.start) >= l.window {
		if l.suppressed > 0 {
			l.emit(fmt.Sprintf("Too many alert log lines: %d more were omitted in the last minute (the alerts were stored and notified as usual; see the Alerts page)", l.suppressed))
		}
		l.start, l.count, l.suppressed = t, 0, 0
	}
}

func (l *logLimiter) Printf(format string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll(l.now())
	if l.count < l.max {
		l.count++
		l.emit(fmt.Sprintf(format, a...))
		return
	}
	l.suppressed++
}

// Flush is called by a timer: when a storm stops and no next log triggers the close-out, it emits the summary line.
func (l *logLimiter) Flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.start.IsZero() && l.now().Sub(l.start) >= l.window {
		l.roll(l.now())
	}
}

// alertLog is the outlet for alert log lines: at most 20 printed individually per minute.
var alertLog = newLogLimiter(20, time.Minute, func(s string) { log.Print(s) }, time.Now)

// defaultMemLimit computes the soft memory limit (bytes): if the user set GOMEMLIMIT (env non-empty), leave it and return 0;
// otherwise 70% of the smaller of the container limit (cgroup) and physical memory, at least 256MB; if memory info cannot be read, return 0 (unset).
// The soft limit only makes GC collect more eagerly near the limit; it never kills the process or rejects allocations.
func defaultMemLimit(env string, readFile func(string) ([]byte, error)) int64 {
	if env != "" {
		return 0
	}
	var total int64
	if b, err := readFile("/proc/meminfo"); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			if f := strings.Fields(ln); len(f) >= 2 && f[0] == "MemTotal:" {
				if kb, err := strconv.ParseInt(f[1], 10, 64); err == nil {
					total = kb << 10
				}
			}
		}
	}
	for _, p := range []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"} {
		b, err := readFile(p)
		if err != nil {
			continue
		}
		if v, err := strconv.ParseInt(string(bytes.TrimSpace(b)), 10, 64); err == nil && v > 0 && (total == 0 || v < total) {
			total = v
		}
	}
	if total == 0 {
		return 0
	}
	lim := total * 7 / 10
	if lim < 256<<20 {
		lim = 256 << 20
	}
	return lim
}

// applyMemLimit sets the soft memory limit at startup and logs a line explaining it.
func applyMemLimit() {
	lim := defaultMemLimit(os.Getenv("GOMEMLIMIT"), os.ReadFile)
	if lim <= 0 {
		return
	}
	debug.SetMemoryLimit(lim)
	log.Printf("Soft memory limit %d MB (70%% of physical or container memory; set the GOMEMLIMIT environment variable to change it)", lim>>20)
}
