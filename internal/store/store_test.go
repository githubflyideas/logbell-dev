package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

func TestStoreAddRecentStatsAlerts(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, 30)
	if err != nil {
		t.Fatal(err)
	}
	ch, cancel := s.Subscribe()
	now := time.Now()
	lines := []string{
		"<187>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down",
		"<190>Dec  4 10:00:00 sw2 hello world",
		"<190>Dec  4 10:00:00 sw1 another",
	}
	for _, l := range lines {
		s.Add(syslog.Parse(l, "10.0.0.1", now))
	}
	if m := <-ch; m.Host != "sw1" {
		t.Fatalf("subscriber must receive log: %+v", m)
	}
	cancel()
	if got := s.Recent("", 7, "", 10); len(got) != 3 || got[0].Message != "another" {
		t.Fatalf("newest first: %+v", got)
	}
	if got := s.Recent("hello", 7, "", 10); len(got) != 1 {
		t.Fatalf("keyword filter: %d", len(got))
	}
	if got := s.Recent("", 3, "", 10); len(got) != 1 {
		t.Fatalf("severity filter: %d", len(got))
	}
	if got := s.Recent("", 7, "sw2", 10); len(got) != 1 {
		t.Fatalf("device filter: %d", len(got))
	}
	st := s.Stats(now)
	if st.Total != 3 || len(st.TopHosts) != 2 || st.TopHosts[0].Host != "sw1" {
		t.Fatalf("statistics: %+v", st)
	}
	s.AddAlert(rules.Alert{Rule: "r1", Time: now})
	s.Flush()
	s.Close()
	// logs written to the database are queryable after restart
	s2, err := Open(dir, 30)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if rows, err := s2.QueryLogs(context.Background(), LogQuery{Text: "hello world", MaxSev: -1}); err != nil || len(rows) != 1 {
		t.Fatalf("logs must persist: %v %v", rows, err)
	}
	// alerts survive restart
	if a := s2.Alerts(); len(a) != 1 || a[0].Rule != "r1" {
		t.Fatalf("alerts must persist: %+v", a)
	}
}

func TestFilePermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	s, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	s.Add(syslog.Parse("<13>Dec  4 10:00:00 h x", "1.1.1.1", time.Now()))
	s.AddAlert(rules.Alert{Rule: "r"})
	s.Close()
	for _, p := range []string{".", "logbell.db"} {
		fi, err := os.Stat(filepath.Join(dir, p))
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s permissions too wide: %v (logs may contain sensitive information, owner access only)", p, fi.Mode().Perm())
		}
	}
}

// TestInsertMultiChunkOrder: across multi-row INSERT chunk boundaries (>200 rows), order, event table and full-text index all line up.
func TestInsertMultiChunkOrder(t *testing.T) {
	s, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now()
	for i := 0; i < 450; i++ {
		s.Add(syslog.Parse(fmt.Sprintf("<187>Dec  4 10:00:01 sw%d %%LINK-3-UPDOWN: Interface GigabitEthernet1/0/%d, changed state to down seq%d", i, i%48, i), "10.0.0.1", now))
	}
	s.Flush()
	if s.Dropped() != 0 {
		t.Fatalf("dropped=%d", s.Dropped())
	}
	rows, err := s.QueryLogs(context.Background(), LogQuery{Event: "port_down", MaxSev: -1, Limit: 500})
	if err != nil || len(rows) != 450 {
		t.Fatalf("event rows=%d err=%v", len(rows), err)
	}
	for i, r := range rows { // newest first: seq449 ... seq0, ids strictly decreasing
		want := fmt.Sprintf("seq%d", 449-i)
		if !strings.HasSuffix(r.Raw, want) {
			t.Fatalf("row %d raw=%q want suffix %s", i, r.Raw, want)
		}
		if i > 0 && rows[i-1].ID != r.ID+1 {
			t.Fatalf("ids not consecutive: %d -> %d", rows[i-1].ID, r.ID)
		}
	}
	rows, err = s.QueryLogs(context.Background(), LogQuery{Text: "seq449", MaxSev: -1, Limit: 10})
	if err != nil || len(rows) != 1 {
		t.Fatalf("fts rows=%d err=%v", len(rows), err)
	}
}

func TestPlaceholders(t *testing.T) {
	cases := []struct {
		rows, cols int
		want       string
	}{
		{1, 1, "(?)"},
		{1, 3, "(?,?,?)"},
		{2, 2, "(?,?),(?,?)"},
		{3, 1, "(?),(?),(?)"},
	}
	for _, c := range cases {
		if got := placeholders(c.rows, c.cols); got != c.want {
			t.Errorf("placeholders(%d,%d)=%q want %q", c.rows, c.cols, got, c.want)
		}
	}
}

// TestInsertEmptyAndSingle: empty batch and single entry do not error (writer boundary).
func TestInsertEmptyAndSingle(t *testing.T) {
	s, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, _, err := s.insert(nil); err != nil {
		t.Fatalf("empty batch: %v", err)
	}
	m := syslog.Parse("<13>Dec  4 10:00:01 host app: hello world", "10.0.0.1", time.Now())
	if _, _, err := s.insert([]syslog.Message{m}); err != nil {
		t.Fatalf("single entry: %v", err)
	}
	rows, err := s.QueryLogs(context.Background(), LogQuery{Text: "hello world", MaxSev: -1})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
}

// TestBatchFailureAccounting: a whole batch failing to write counts wholly as dropped: written+dropped=received, nothing short, no half batch stored.
func TestBatchFailureAccounting(t *testing.T) {
	s, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now()
	for i := 0; i < 10; i++ {
		s.Add(syslog.Parse(fmt.Sprintf("<13>Dec  4 10:00:01 host app: ok %d", i), "10.0.0.1", now))
	}
	s.Flush()
	if s.written.Load() != 10 || s.Dropped() != 0 {
		t.Fatalf("written=%d dropped=%d", s.written.Load(), s.Dropped())
	}
	// break the event table: the multi-row write fails at the event chunk and the whole batch rolls back
	if _, err := s.shards[len(s.shards)-1].db.Exec(`DROP TABLE log_events`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 250; i++ { // across the 200-row chunking
		s.Add(syslog.Parse(fmt.Sprintf("<187>Dec  4 10:00:01 sw%d %%LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down seq%d", i, i), "10.0.0.1", now))
	}
	s.Flush()
	if s.written.Load() != 10 {
		t.Fatalf("failed batch must not partially store written=%d", s.written.Load())
	}
	if s.Dropped() != 250 {
		t.Fatalf("failed batch must count wholly as dropped dropped=%d", s.Dropped())
	}
	if s.written.Load()+s.Dropped() != 260 {
		t.Fatal("accounts do not balance")
	}
	rows, err := s.QueryLogs(context.Background(), LogQuery{Text: "seq249", MaxSev: -1})
	if err != nil || len(rows) != 0 {
		t.Fatalf("failed batch must not be found after rollback rows=%d err=%v", len(rows), err)
	}
}

// After a restart (or an upgrade swapping the binary), overview statistics must recover the last 60 minutes from the DB,
// otherwise the page shows "no logs received yet" alongside a full log table.
func TestStatsSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if st := s.Stats(time.Now()); st.Any || st.Total != 0 {
		t.Fatalf("new DB must have no statistics: %+v", st)
	}
	now := time.Now()
	s.Add(syslog.Parse("<187>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down", "10.0.0.1", now))
	s.Add(syslog.Parse("<190>Dec  4 10:00:00 sw2 hello", "10.0.0.2", now.Add(-10*time.Minute)))
	s.Add(syslog.Parse("<190>Dec  4 10:00:00 sw3 old", "10.0.0.3", now.Add(-2*time.Hour)))
	before := s.Stats(now)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s, err = Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	st := s.Stats(now)
	if !st.Any || st.Total != 2 || st.Total != before.Total {
		t.Fatalf("after restart last 60 minutes want 2 (before restart %d): %+v", before.Total, st)
	}
	if st.ByLevel["error"] != 1 || st.ByLevel["info"] != 1 || len(st.TopHosts) != 2 {
		t.Fatalf("severity and device statistics must recover: %+v", st)
	}
	if st.PerMin[59] != 1 || st.PerMin[49] != 1 {
		t.Fatalf("per-minute distribution must recover: %v", st.PerMin)
	}

	// Only logs from 2 hours ago: last 60 minutes is 0, but the DB holds logs, so onboarding no longer shows.
	dir2 := t.TempDir()
	s2, err := Open(dir2, 0)
	if err != nil {
		t.Fatal(err)
	}
	s2.Add(syslog.Parse("<190>Dec  4 10:00:00 sw3 old", "10.0.0.3", now.Add(-2*time.Hour)))
	s2.Close()
	s2, err = Open(dir2, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if st := s2.Stats(now); st.Total != 0 || !st.Any {
		t.Fatalf("old logs stay out of 60-minute statistics, but any is true: %+v", st)
	}
}

// When the disk is nearly full and the file archive has nothing left to delete, delete the earliest day from the database; with only today left, delete nothing.
func TestPurgeOldestDay(t *testing.T) {
	loc := time.UTC // shards by UTC date; one day = one file
	s, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, loc)
	if d, err := s.PurgeOldestDay(now, loc); d != "" || err != nil {
		t.Fatalf("empty DB: %q %v", d, err)
	}
	for _, at := range []time.Time{
		time.Date(2026, 12, 9, 23, 59, 0, 0, loc), time.Date(2026, 12, 9, 1, 0, 0, 0, loc),
		time.Date(2026, 12, 10, 0, 0, 1, 0, loc), now,
	} {
		s.Add(syslog.Parse("<190>Dec  9 10:00:00 sw1 x", "10.0.0.1", at))
	}
	s.Flush()
	count := func() int {
		rows, err := s.QueryLogs(context.Background(), LogQuery{MaxSev: -1})
		if err != nil {
			t.Fatal(err)
		}
		return len(rows)
	}
	if d, err := s.PurgeOldestDay(now, loc); d != "2026-12-09" || err != nil || count() != 2 {
		t.Fatalf("want the two 12-09 entries deleted: %q %v %d left", d, err, count())
	}
	if d, _ := s.PurgeOldestDay(now, loc); d != "2026-12-10" || count() != 1 {
		t.Fatalf("delete 12-10 next: %q %d left", d, count())
	}
	if d, _ := s.PurgeOldestDay(now, loc); d != "" || count() != 1 {
		t.Fatalf("only today left, delete nothing: %q %d left", d, count())
	}
}

// seedRuleLogs stores logs with the given raw text and matched rule names.
func seedRuleLogs(t *testing.T, logs map[string][]syslog.RuleMatch) *Store {
	t.Helper()
	s, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	now := time.Now()
	for raw, ms := range logs {
		s.Add(syslog.Message{Received: now, Time: now, Source: "10.0.0.1", Host: "sw1", Severity: 4, Raw: raw, Message: raw, Matches: ms})
	}
	s.Flush()
	return s
}

func rule(name string, kw ...string) syslog.RuleMatch {
	return syslog.RuleMatch{Index: 1, Rule: name, Keywords: kw}
}

func queryRaws(t *testing.T, s *Store, q LogQuery) []string {
	t.Helper()
	q.MaxSev = -1
	rows, err := s.QueryLogs(context.Background(), q)
	if err != nil {
		t.Fatalf("QueryLogs(%+v): %v", q, err)
	}
	out := []string{}
	for _, r := range rows {
		out = append(out, r.Raw)
	}
	return out
}

func wantRaws(t *testing.T, got []string, want ...string) {
	t.Helper()
	set := map[string]int{}
	for _, g := range got {
		set[g]++
	}
	ok := len(got) == len(want)
	for _, w := range want {
		if set[w] != 1 {
			ok = false
		}
	}
	if !ok {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRuleFilterIsExactMatch(t *testing.T) {
	s := seedRuleLogs(t, map[string][]syslog.RuleMatch{
		"link changed on Gi0/1":  {rule("Port down")},
		"link changed on Gi0/2":  {rule("Port")},
		"cpu high":               {rule("CPU high"), rule("Port down")},
		"unmatched line":         nil,
		"another unmatched line": nil,
	})
	if got := queryRaws(t, s, LogQuery{Rule: "%"}); len(got) != 0 {
		t.Errorf("rule=%% returned %q, want no logs", got)
	}
	if got := queryRaws(t, s, LogQuery{Rule: "_"}); len(got) != 0 {
		t.Errorf("rule=_ returned %q, want no logs", got)
	}
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "Port"}), "link changed on Gi0/2")
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "Port down"}), "link changed on Gi0/1", "cpu high")
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "port down"})) // exact, case-sensitive name
	if got := queryRaws(t, s, LogQuery{}); len(got) != 5 {
		t.Errorf("no filter returned %d logs, want 5", len(got))
	}
}

func TestRuleFilterSpecialCharacters(t *testing.T) {
	names := []string{
		"disk_full",
		"100% cpu",
		`say "hello"`,
		`back\slash`,
		`a,b}c{d`,
		"温度<高>&",
	}
	logs := map[string][]syslog.RuleMatch{
		"plain disk full":  {rule("diskXfull")},
		"plain 100 cpu":    {rule("100 cpu")},
		"plain cpu":        {rule("cpu")},
		"keyword decoy":    {rule("other", `"rule":"disk_full"`)},
		"multi rule plain": {rule("diskXfull"), rule("cpu")},
	}
	for _, n := range names {
		logs["hit "+n] = []syslog.RuleMatch{rule(n)}
	}
	s := seedRuleLogs(t, logs)
	for _, n := range names {
		wantRaws(t, queryRaws(t, s, LogQuery{Rule: n}), "hit "+n)
	}
	// LIKE wildcards are literal: "disk_full" must not match "diskXfull".
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "disk_full"}), "hit disk_full")
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "100% cpu"}), "hit 100% cpu")
}

func TestRuleFilterInMatchesFallback(t *testing.T) {
	s := seedRuleLogs(t, map[string][]syslog.RuleMatch{
		// "neighbor" only appears in the recorded rule name, so the raw-text
		// search finds nothing and the matches fallback runs.
		"%BGP-5-ADJCHANGE: peer 10.0.0.2 Down": {rule("BGP neighbor down")},
		"Gi0/3 state changed":                  {rule("Port down", "neighbor")},
		"Gi0/4 state changed":                  {rule("Port down")},
	})
	wantRaws(t, queryRaws(t, s, LogQuery{Text: "neighbor"}), "%BGP-5-ADJCHANGE: peer 10.0.0.2 Down", "Gi0/3 state changed")
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "Port down", Text: "neighbor"}), "Gi0/3 state changed")
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "BGP neighbor down", Text: "neighbor"}), "%BGP-5-ADJCHANGE: peer 10.0.0.2 Down")
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "Port", Text: "neighbor"}))
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "%", Text: "neighbor"}))
	// Multi-token fallback path with a rule filter.
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "Port down", Text: "neighbor port"}), "Gi0/3 state changed")
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "BGP neighbor down", Text: "neighbor port"}))
}
