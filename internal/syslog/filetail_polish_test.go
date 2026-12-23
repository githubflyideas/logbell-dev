package syslog

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// All simultaneous errors show together, none overwriting another.
func TestFileTailStatusShowsAllErrors(t *testing.T) {
	ft := NewFileTailer(nil, "")
	ft.loadError = "load boom"
	ft.saveError = "save boom"
	ft.lastError = "scan boom"
	got := ft.Status().LastError
	for _, want := range []string{"load boom", "save boom", "scan boom"} {
		if !strings.Contains(got, want) {
			t.Fatalf("Status().LastError=%q, missing %q", got, want)
		}
	}
}

// Errors from several files in one scan show together, not just the first.
func TestFileTailScanShowsMultipleErrors(t *testing.T) {
	dir := t.TempDir()
	var paths []string
	ft := NewFileTailer(nil, "")
	for _, name := range []string{"a.log", "b.log"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x\n"), 0o000); err != nil {
			t.Fatal(err)
		}
		if f, err := os.Open(p); err == nil { // permission bits do not stop root and the like; skip
			f.Close()
			t.Skip("unreadable-file setup ineffective for this user")
		}
		paths = append(paths, p)
		ft.state.Files[p] = fileOffset{Offset: 0, LastSeen: time.Now()}
	}
	ft.Reload(true, paths)
	ft.scanOnce(context.Background())
	got := ft.Status().LastError
	for _, p := range paths {
		if !strings.Contains(got, p) {
			t.Fatalf("Status().LastError=%q, missing error for %s", got, p)
		}
	}
}

// Drop-rule discards must be counted, never silent.
func TestPipelineFilteredCounter(t *testing.T) {
	before := Stats.Filtered.Load()
	handled := 0
	p := NewPipeline(func(Message) { handled++ })
	p.Drop = func(m Message) bool { return strings.Contains(m.Raw, "ntp_sync") }
	now := time.Now()
	p.Line([]byte("<190>Dec 10 10:00:00 sw1 %SYS-6-NTP_SYNC: ntp_sync"), "10.0.0.1", "udp", now, true)
	p.Line([]byte("<189>Dec 10 10:00:01 sw1 %SYS-5-RELOAD: Reload requested"), "10.0.0.1", "udp", now, true)
	p.Close()
	if got := Stats.Filtered.Load() - before; got != 1 {
		t.Fatalf("Filtered delta=%d, want 1", got)
	}
	if handled != 1 {
		t.Fatalf("handled=%d, want 1 (dropped line must not reach handler)", handled)
	}
}
