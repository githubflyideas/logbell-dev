package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

func TestQueryLogs(t *testing.T) {
	s, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
	lines := []struct {
		at   time.Duration
		src  string
		line string
	}{
		{0, "10.0.0.1", "<187>Dec  1 10:00:00 core1 %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down"},
		{time.Minute, "10.0.0.1", "<190>Dec  1 10:01:00 core1 %SYS-6-LOGIN: user admin login succeeded"},
		{time.Hour, "10.0.0.2", "<187>Dec  1 11:00:00 core2 %LINK-3-UPDOWN: Interface Gi1/0/2, changed state to down"},
		{2 * time.Hour, "10.0.0.3", "<190>Dec  1 12:00:00 edge 100%_done ok"},
	}
	for _, l := range lines {
		s.Add(syslog.Parse(l.line, l.src, base.Add(l.at)))
	}
	s.Flush()
	ctx := context.Background()
	n := func(q LogQuery) int {
		t.Helper()
		if q.MaxSev == 0 {
			q.MaxSev = -1
		}
		r, err := s.QueryLogs(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		return len(r)
	}
	cases := []struct {
		name string
		q    LogQuery
		want int
	}{
		{"all", LogQuery{}, 4},
		{"time range", LogQuery{From: base.Add(30 * time.Minute), To: base.Add(90 * time.Minute)}, 1},
		{"device name", LogQuery{Host: "core1"}, 2},
		{"Source IP", LogQuery{Host: "10.0.0.2"}, 1},
		{"Level", LogQuery{MaxSev: 3}, 2},
		{"event ", LogQuery{Event: "port_down"}, 2},
		{"keyword (full-text index)", LogQuery{Text: "gi1/0/2"}, 1},
		{"non-ASCII keyword", LogQuery{Text: "login succeeded"}, 1},
		{"short keyword (with start time)", LogQuery{Text: "ok", From: base}, 1},
		{"short keyword (without start time searches the last 24 hours only)", LogQuery{Text: "ok"}, 0},
		{"LIKE wildcard escaping", LogQuery{Text: "%_", From: base}, 1},
		{"quotes", LogQuery{Text: `a"b`}, 0},
		{"combined", LogQuery{Host: "core1", Event: "port_down", Text: "changed"}, 1},
		{"row limit", LogQuery{Limit: 2}, 2},
	}
	for _, c := range cases {
		if got := n(c.q); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	all, _ := s.QueryLogs(ctx, LogQuery{MaxSev: -1})
	if all[0].Host != "edge" || all[0].Level != "info" || all[3].Fields["interface"] == "" || len(all[3].Events) == 0 {
		t.Fatalf("field restore: %+v", all[3])
	}
	page, _ := s.QueryLogs(ctx, LogQuery{MaxSev: -1, BeforeID: all[1].ID})
	if len(page) != 2 || page[0].ID != all[2].ID {
		t.Fatal("paging")
	}
	if !all[0].Received.Equal(base.Add(2 * time.Hour)) {
		t.Fatalf("time: %v", all[0].Received)
	}
}

func TestQueryAlertsAndRetention(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, 7)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	old := now.AddDate(0, 0, -10)
	for i := 0; i < 5; i++ {
		s.Add(syslog.Parse(fmt.Sprintf("<190>Dec  1 10:00:00 sw old line %d", i), "10.0.0.1", old))
	}
	s.Add(syslog.Parse("<190>Dec  1 10:00:00 sw fresh line", "10.0.0.1", now))
	s.AddAlert(rules.Alert{Rule: "Old rule", Key: "sw", Host: "sw", Time: old, Text: "old"})
	s.AddAlert(rules.Alert{Rule: "Port down", Key: "sw Gi1/0/1", Host: "sw", Addr: "10.0.0.1", Time: now, Text: "Gi1/0/1 down"})
	s.Flush()
	ctx := context.Background()
	if a, _ := s.QueryAlerts(ctx, AlertQuery{Text: "Gi1/0/1"}); len(a) != 1 || a[0].Rule != "Port down" {
		t.Fatalf("alert keyword: %+v", a)
	}
	if a, _ := s.QueryAlerts(ctx, AlertQuery{Host: "10.0.0.1"}); len(a) != 1 {
		t.Fatal("alert device")
	}
	if a, _ := s.QueryAlerts(ctx, AlertQuery{From: now.Add(-time.Hour)}); len(a) != 1 {
		t.Fatal("alert time")
	}
	all, _ := s.QueryAlerts(ctx, AlertQuery{})
	if len(all) != 2 {
		t.Fatal(len(all))
	}
	if a, _ := s.QueryAlerts(ctx, AlertQuery{BeforeID: all[0].ID, To: now.Add(time.Hour), Limit: 10}); len(a) != 1 {
		t.Fatal("alert paging")
	}
	s.purge(now)
	if r, _ := s.QueryLogs(ctx, LogQuery{MaxSev: -1}); len(r) != 1 || r[0].Message.Message != "fresh line" {
		t.Fatalf("only new logs must remain: %+v", r)
	}
	if r, _ := s.QueryLogs(ctx, LogQuery{MaxSev: -1, Text: "old line"}); len(r) != 0 {
		t.Fatal("full-text index must be cleaned too")
	}
	if a, _ := s.QueryAlerts(ctx, AlertQuery{}); len(a) != 1 {
		t.Fatal("expired alerts must be cleaned")
	}
	s.Close()
	s.Close() // repeated close is harmless
	(&Store{retention: 0}).purge(now)
}

// Write errors must not be swallowed: counted, and reported by the health check.
func TestWriteErrorsReported(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.Health(); !ok {
		t.Fatal("initially healthy")
	}
	s.Add(syslog.Parse("<190>Dec  1 10:00:00 sw first", "1.1.1.1", time.Now()))
	s.Flush()
	s.shards[len(s.shards)-1].db.Exec(`DROP TABLE logs`) // simulate corruption of today's shard
	s.db.Exec(`DROP TABLE alerts`)                       // and of the alert table in the main DB
	s.Add(syslog.Parse("<190>Dec  1 10:00:00 sw x", "1.1.1.1", time.Now()))
	s.Flush()
	s.AddAlert(rules.Alert{Rule: "r", Time: time.Now()})
	ok, detail := s.Health()
	if ok || s.errCount.Load() < 2 {
		t.Fatalf("write failure must be reported: %v %s", ok, detail)
	}
	s.Close()
	s.Add(syslog.Parse("x", "1.1.1.1", time.Now())) // write after close: counted as error, no crash
	if s.errCount.Load() < 3 {
		t.Fatal("write after close must count as error")
	}
	// Open errors when the database file is unusable
	bad := filepath.Join(t.TempDir(), "d")
	os.MkdirAll(filepath.Join(bad, "logbell.db"), 0o700)
	if _, err := Open(bad, 0); err == nil {
		t.Fatal("database path being a directory must error")
	}
}

// TestAddDropsWhenFull: when writing cannot keep up it drops and counts, without blocking the caller.
func TestAddDropsWhenFull(t *testing.T) {
	// no writer goroutine, queue capacity 1: the second entry is "queue full"
	s := &Store{q: make(chan queued, 1), qbytes: syslog.NewBudget(queueBytes), buckets: map[int64]*Bucket{}, subs: map[chan syslog.Message]struct{}{}}
	s.Add(syslog.Parse("<190>Dec  1 10:00:00 sw first", "10.0.0.1", time.Now()))
	done := make(chan struct{})
	go func() {
		s.Add(syslog.Parse("<190>Dec  1 10:00:00 sw x", "10.0.0.1", time.Now()))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Add blocked when queue full")
	}
	if s.Dropped() != 1 {
		t.Fatalf("dropped = %d", s.Dropped())
	}
	if ok, detail := s.Health(); ok {
		t.Fatalf("health after drop must be abnormal: %s", detail)
	}
}
