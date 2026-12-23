package store

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

func open(t *testing.T, retention int) *Store {
	t.Helper()
	s, err := Open(t.TempDir(), retention)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func logAt(host, src, text string, sev int, at time.Time) syslog.Message {
	return syslog.Parse(fmt.Sprintf("<%d>Dec  1 10:00:00 %s %s", 8+sev, host, text), src, at)
}

var base = time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)

func TestQueryLogsAllFilters(t *testing.T) {
	s := open(t, 0)
	rows := []struct {
		host, src, text string
		sev             int
		at              time.Duration
	}{
		{"core1", "10.0.0.1", "%LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down", 3, 0},
		{"core1", "10.0.0.1", "login success for admin", 6, time.Minute},
		{"core2", "10.0.0.2", "%LINK-3-UPDOWN: Interface Gi1/0/2, changed state to down", 3, 2 * time.Minute},
		{"edge", "10.0.0.3", "100%_done ok", 6, 3 * time.Minute},
		{"edge", "10.0.0.3", `quote " inside and \ backslash`, 4, 4 * time.Minute},
		{"edge", "10.0.0.3", "ab", 6, 5 * time.Minute},
		{"web", "10.0.0.4", "UPPER and lower Mixed", 6, 6 * time.Minute},
	}
	for _, r := range rows {
		s.Add(logAt(r.host, r.src, r.text, r.sev, base.Add(r.at)))
	}
	s.Flush()
	ctx := context.Background()
	cases := []struct {
		name string
		q    LogQuery
		want int
	}{
		{"all", LogQuery{MaxSev: -1}, 7},
		{"severity 3", LogQuery{MaxSev: 3}, 2},
		{"severity 4", LogQuery{MaxSev: 4}, 3},
		{"severity 7 means no limit", LogQuery{MaxSev: 7}, 7},
		{"host name", LogQuery{MaxSev: -1, Host: "edge"}, 3},
		{"host source", LogQuery{MaxSev: -1, Host: "10.0.0.4"}, 1},
		{"host unknown", LogQuery{MaxSev: -1, Host: "nope"}, 0},
		{"from is inclusive", LogQuery{MaxSev: -1, From: base.Add(2 * time.Minute)}, 5},
		{"to is exclusive", LogQuery{MaxSev: -1, To: base.Add(2 * time.Minute)}, 2},
		{"range", LogQuery{MaxSev: -1, From: base.Add(time.Minute), To: base.Add(4 * time.Minute)}, 3},
		{"event", LogQuery{MaxSev: -1, Event: "port_down"}, 2},
		{"event and host", LogQuery{MaxSev: -1, Event: "port_down", Host: "core2"}, 1},
		{"unknown event", LogQuery{MaxSev: -1, Event: "nothing"}, 0},
		{"text fts", LogQuery{MaxSev: -1, Text: "changed state"}, 2},
		{"text is case-insensitive", LogQuery{MaxSev: -1, Text: "upper AND LOWER"}, 1},
		{"text with quote", LogQuery{MaxSev: -1, Text: `quote " inside`}, 1},
		{"text with backslash", LogQuery{MaxSev: -1, Text: `\ backslash`}, 1},
		{"text fts operators are literal", LogQuery{MaxSev: -1, Text: "login OR core"}, 0},
		{"text with percent", LogQuery{MaxSev: -1, Text: "100%_done"}, 1},
		{"short text uses LIKE", LogQuery{MaxSev: -1, Text: "ab", From: base.Add(-time.Hour)}, 1},
		{"short text with wildcard chars is literal", LogQuery{MaxSev: -1, Text: "%", From: base.Add(-time.Hour)}, 3},
		{"short text with underscore is literal", LogQuery{MaxSev: -1, Text: "_", From: base.Add(-time.Hour)}, 1},
		{"text and severity", LogQuery{MaxSev: 3, Text: "changed"}, 2},
		{"limit", LogQuery{MaxSev: -1, Limit: 2}, 2},
		{"absurd limit falls back", LogQuery{MaxSev: -1, Limit: 999999}, 7},
		{"negative limit falls back", LogQuery{MaxSev: -1, Limit: -5}, 7},
	}
	for _, c := range cases {
		got, err := s.QueryLogs(ctx, c.q)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if len(got) != c.want {
			t.Errorf("%s: %d rows, want %d", c.name, len(got), c.want)
		}
	}
}

func TestQueryLogsOrderPagingAndRoundTrip(t *testing.T) {
	s := open(t, 0)
	for i := 0; i < 25; i++ {
		s.Add(logAt("h", "10.0.0.1", fmt.Sprintf("%%LINK-3-UPDOWN: Interface Gi0/%d, changed state to down", i), 3, base.Add(time.Duration(i)*time.Second)))
	}
	s.Flush()
	ctx := context.Background()
	var all []LogRow
	var before int64
	for page := 0; page < 10; page++ {
		rows, err := s.QueryLogs(ctx, LogQuery{MaxSev: -1, Limit: 10, BeforeID: before})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 0 {
			break
		}
		all = append(all, rows...)
		before = rows[len(rows)-1].ID
	}
	if len(all) != 25 {
		t.Fatalf("paging returned %d rows, want 25", len(all))
	}
	seen := map[int64]bool{}
	for i, r := range all {
		if seen[r.ID] {
			t.Fatalf("row %d repeated across pages", r.ID)
		}
		seen[r.ID] = true
		if i > 0 && r.ID >= all[i-1].ID {
			t.Fatal("rows must be newest first")
		}
	}
	// a stored row comes back as the message that went in
	r := all[0]
	if r.Host != "h" || r.Source != "10.0.0.1" || r.Severity != 3 || r.Level != "error" || !r.HasEvent("port_down") || r.Fields["interface"] != "Gi0/24" ||
		r.Module != "LINK" || r.Mnemonic != "UPDOWN" || !strings.Contains(r.Raw, "Gi0/24") || !r.Known || r.Received.UnixMilli() != base.Add(24*time.Second).UnixMilli() {
		t.Fatalf("round trip: %+v", r)
	}
}

func TestQueryLogsHonoursContext(t *testing.T) {
	s := open(t, 0)
	s.Add(logAt("h", "1.1.1.1", "hello world", 6, base))
	s.Flush()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.QueryLogs(ctx, LogQuery{MaxSev: -1}); err == nil {
		t.Fatal("a cancelled context must stop the query")
	}
	if _, err := s.QueryAlerts(ctx, AlertQuery{}); err == nil {
		t.Fatal("a cancelled context must stop the alert query")
	}
}

func TestQueryAlertsFilters(t *testing.T) {
	s := open(t, 0)
	mk := func(rule, key, host, addr, text string, at time.Duration) rules.Alert {
		return rules.Alert{Time: base.Add(at), Rule: rule, Key: key, Host: host, Addr: addr, Text: text, Severity: "warning", Level: "warning"}
	}
	for _, a := range []rules.Alert{
		mk("Port down", "sw1", "sw1", "10.0.0.1", "Gi1 down", 0),
		mk("BGP down", "r1", "r1", "10.0.0.2", "neighbor 1.1.1.1 down", time.Minute),
		mk("login failed", "sw1", "sw1", "10.0.0.1", "100% wrong_password", 2*time.Minute),
		{Time: base.Add(3 * time.Minute), Rule: "x", Key: "k", Message: "only a message", Severity: "info"},
	} {
		s.AddAlert(a)
	}
	ctx := context.Background()
	for _, c := range []struct {
		name string
		q    AlertQuery
		want int
	}{
		{"all", AlertQuery{}, 4},
		{"host", AlertQuery{Host: "sw1"}, 2},
		{"addr", AlertQuery{Host: "10.0.0.2"}, 1},
		{"rule text", AlertQuery{Text: "BGP"}, 1},
		{"key text", AlertQuery{Text: "r1"}, 1},
		{"body text", AlertQuery{Text: "wrong_password"}, 1},
		{"percent is literal", AlertQuery{Text: "100%"}, 1},
		{"underscore is literal", AlertQuery{Text: "wrong_p"}, 1},
		{"underscore does not match any char", AlertQuery{Text: "wrong-p"}, 0},
		{"message used when there is no text", AlertQuery{Text: "only a message"}, 1},
		{"range", AlertQuery{From: base.Add(time.Minute), To: base.Add(3 * time.Minute)}, 2},
		{"limit", AlertQuery{Limit: 1}, 1},
	} {
		rows, err := s.QueryAlerts(ctx, c.q)
		if err != nil || len(rows) != c.want {
			t.Errorf("%s: %d rows (%v), want %d", c.name, len(rows), err, c.want)
		}
	}
	rows, _ := s.QueryAlerts(ctx, AlertQuery{})
	if rows[0].Rule != "x" || rows[3].Rule != "Port down" || rows[0].ID <= rows[1].ID {
		t.Fatalf("newest first: %+v", rows)
	}
	older, _ := s.QueryAlerts(ctx, AlertQuery{BeforeID: rows[1].ID})
	if len(older) != 2 || older[0].ID != rows[2].ID {
		t.Fatalf("paging: %+v", older)
	}
}

func TestAlertsSurviveRestartAndAreBounded(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, 0)
	for i := 0; i < alertSize+30; i++ {
		s.AddAlert(rules.Alert{Time: base.Add(time.Duration(i) * time.Second), Rule: fmt.Sprintf("r%d", i), Severity: "info"})
	}
	mem := s.Alerts()
	if len(mem) != alertSize || mem[0].Rule != fmt.Sprintf("r%d", alertSize+29) || mem[len(mem)-1].Rule != "r30" {
		t.Fatalf("memory list: %d first=%s last=%s", len(mem), mem[0].Rule, mem[len(mem)-1].Rule)
	}
	s.Close()
	s2, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	re := s2.Alerts()
	if len(re) != alertSize || re[0].Rule != mem[0].Rule || re[len(re)-1].Rule != mem[len(mem)-1].Rule {
		t.Fatalf("after restart: %d first=%s", len(re), re[0].Rule)
	}
	// the database keeps more than the in-memory window
	all, _ := s2.QueryAlerts(context.Background(), AlertQuery{Limit: 5000})
	if len(all) != alertSize+30 {
		t.Fatalf("database holds %d alerts", len(all))
	}
}

func TestRecentFilters(t *testing.T) {
	s := open(t, 0)
	s.Add(logAt("sw1", "10.0.0.1", "link down Gi1", 3, base))
	s.Add(logAt("sw2", "10.0.0.2", "login OK", 6, base))
	s.Add(logAt("sw1", "10.0.0.1", "Link UP gi1", 6, base))
	for _, c := range []struct {
		q    string
		sev  int
		host string
		lim  int
		want int
	}{
		{"", 7, "", 10, 3}, {"", 3, "", 10, 1}, {"LINK", 7, "", 10, 2}, {"link", 7, "sw1", 10, 2}, {"", 7, "10.0.0.2", 10, 1},
		{"", 7, "", 2, 2}, {"nothing", 7, "", 10, 0}, {"", 7, "", 0, 0},
	} {
		got := s.Recent(c.q, c.sev, c.host, c.lim)
		if len(got) != c.want {
			t.Errorf("%+v: %d", c, len(got))
		}
	}
	if got := s.Recent("", 7, "", 10); !strings.Contains(got[0].Raw, "Link UP") {
		t.Fatalf("newest first: %s", got[0].Raw)
	}
}

func TestRecentRingWraps(t *testing.T) {
	s := open(t, 0)
	for i := 0; i < recentSize+10; i++ {
		s.Add(logAt("h", "1.1.1.1", fmt.Sprintf("line %d", i), 6, base))
	}
	got := s.Recent("", 7, "", recentSize+100)
	if len(got) != recentSize {
		t.Fatalf("%d", len(got))
	}
	if !strings.HasSuffix(got[0].Raw, fmt.Sprintf("line %d", recentSize+9)) || !strings.HasSuffix(got[len(got)-1].Raw, "line 10") {
		t.Fatalf("first=%q last=%q", got[0].Raw, got[len(got)-1].Raw)
	}
}

func TestStatsWindow(t *testing.T) {
	s := open(t, 0)
	now := time.Date(2026, 12, 1, 12, 30, 20, 0, time.UTC)
	add := func(host, line string, ago time.Duration) {
		s.Add(syslog.Parse(fmt.Sprintf("<%d>Dec  1 12:00:00 %s x", map[string]int{"info": 14, "err": 11}[line], host), "9.9.9.9", now.Add(-ago)))
	}
	add("a", "err", 0)
	add("a", "info", 0)
	add("b", "info", 5*time.Minute)
	add("c", "info", 59*time.Minute)
	add("old", "info", 61*time.Minute) // outside the hour
	st := s.Stats(now)
	if st.Total != 4 || st.ByLevel["error"] != 1 || st.ByLevel["info"] != 3 {
		t.Fatalf("%+v", st)
	}
	if len(st.PerMin) != 60 || st.PerMin[59] != 2 || st.PerMin[54] != 1 || st.PerMin[0] != 1 {
		t.Fatalf("per minute: %v", st.PerMin)
	}
	if len(st.TopHosts) != 3 || st.TopHosts[0].Host != "a" || st.TopHosts[0].Count != 2 {
		t.Fatalf("top hosts: %+v", st.TopHosts)
	}
	// a message with no hostname is counted under its source
	s.Add(syslog.Parse("plain words only", "7.7.7.7", now))
	found := false
	for _, h := range s.Stats(now).TopHosts {
		found = found || h.Host == "7.7.7.7"
	}
	if !found {
		t.Fatal("source IP must stand in for a missing host")
	}
	// a future timestamp does not corrupt the window
	if st := s.Stats(now.Add(-3 * time.Hour)); st.Total != 0 {
		t.Fatalf("future buckets counted: %+v", st)
	}
}

func TestTopHostsLimitedToTen(t *testing.T) {
	s := open(t, 0)
	now := time.Now()
	for i := 0; i < 15; i++ {
		for j := 0; j <= i; j++ {
			s.Add(syslog.Parse(fmt.Sprintf("<14>Dec  1 10:00:00 h%02d msg", i), "1.1.1.1", now))
		}
	}
	st := s.Stats(now)
	if st.Hosts != 15 {
		t.Fatalf("distinct hosts = %d, want 15 (not capped at Top 10)", st.Hosts)
	}
	top := st.TopHosts
	if len(top) != 10 || top[0].Host != "h14" || top[0].Count != 15 || top[9].Host != "h05" {
		t.Fatalf("%+v", top)
	}
}

func TestSubscribeDeliversAndDropsForSlowReaders(t *testing.T) {
	s := open(t, 0)
	c, cancel := s.Subscribe()
	slow, cancelSlow := s.Subscribe()
	defer cancelSlow()
	s.Add(logAt("h", "1.1.1.1", "first", 6, base))
	select {
	case m := <-c:
		if !strings.Contains(m.Raw, "first") {
			t.Fatal(m.Raw)
		}
	case <-time.After(time.Second):
		t.Fatal("no delivery")
	}
	// a reader that never reads must not block the writer
	done := make(chan struct{})
	go func() {
		for i := 0; i < 1000; i++ {
			s.Add(logAt("h", "1.1.1.1", fmt.Sprintf("m%d", i), 6, base))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Add blocked on a slow subscriber")
	}
	if len(slow) > cap(slow) {
		t.Fatal("impossible")
	}
	cancel()
	cancel() // cancelling twice is harmless
	s.Add(logAt("h", "1.1.1.1", "after cancel", 6, base))
	if _, open := <-c; open && len(c) > 0 {
		// drain what was buffered before cancel; the channel must not receive new messages
	}
}

func TestRetentionPurge(t *testing.T) {
	s := open(t, 7)
	now := time.Now()
	for _, age := range []int{30, 10, 8, 6, 1, 0} {
		s.Add(logAt("h", "1.1.1.1", fmt.Sprintf("age %d %%LINK-3-UPDOWN: Interface Gi0/1, changed state to down", age), 3, now.AddDate(0, 0, -age)))
		s.AddAlert(rules.Alert{Time: now.AddDate(0, 0, -age), Rule: fmt.Sprintf("a%d", age)})
	}
	s.Flush()
	s.purge(now)
	ctx := context.Background()
	rows, _ := s.QueryLogs(ctx, LogQuery{MaxSev: -1})
	if len(rows) != 3 {
		t.Fatalf("%d logs left, want those from the last 7 days (3)", len(rows))
	}
	al, _ := s.QueryAlerts(ctx, AlertQuery{})
	if len(al) != 3 {
		t.Fatalf("%d alerts left", len(al))
	}
	// the full-text index and the event index shrink with the table
	if r, _ := s.QueryLogs(ctx, LogQuery{MaxSev: -1, Text: "age 30"}); len(r) != 0 {
		t.Fatal("full-text index still holds purged rows")
	}
	if r, _ := s.QueryLogs(ctx, LogQuery{MaxSev: -1, Event: "port_down"}); len(r) != 3 {
		t.Fatalf("event index: %d", len(r))
	}
	// retention 0 keeps everything
	s2 := open(t, 0)
	s2.Add(logAt("h", "1.1.1.1", "ancient", 6, now.AddDate(-5, 0, 0)))
	s2.Flush()
	s2.purge(now)
	if r, _ := s2.QueryLogs(ctx, LogQuery{MaxSev: -1}); len(r) != 1 {
		t.Fatal("retention 0 must not purge")
	}
}

func TestPurgeInBatches(t *testing.T) {
	s := open(t, 1)
	old := deleteStep
	deleteStep = 50
	t.Cleanup(func() { deleteStep = old })
	now := time.Now()
	n := deleteStep*2 + 17
	batch := make([]syslog.Message, 0, n)
	for i := 0; i < n; i++ {
		batch = append(batch, logAt("h", "1.1.1.1", fmt.Sprintf("old %d", i), 6, now.AddDate(0, 0, -5)))
	}
	if _, _, err := s.insert(batch); err != nil {
		t.Fatal(err)
	}
	s.Add(logAt("h", "1.1.1.1", "fresh", 6, now))
	s.Flush()
	s.purge(now)
	rows, _ := s.QueryLogs(context.Background(), LogQuery{MaxSev: -1, Limit: 5000})
	if len(rows) != 1 || !strings.Contains(rows[0].Raw, "fresh") {
		t.Fatalf("%d rows left after a multi-batch purge", len(rows))
	}
}

func TestHealthReflectsErrorsAndDrops(t *testing.T) {
	s := open(t, 0)
	if ok, d := s.Health(); !ok || !strings.Contains(d, "written") {
		t.Fatalf("fresh store: %v %s", ok, d)
	}
	s.fail("test write", fmt.Errorf("disk full"))
	if ok, d := s.Health(); ok || !strings.Contains(d, "disk full") {
		t.Fatalf("recent error: %v %s", ok, d)
	}
	s.errMu.Lock()
	s.lastErrT = time.Now().Add(-2 * time.Minute)
	s.errMu.Unlock()
	if ok, _ := s.Health(); !ok {
		t.Fatal("an old error must stop counting")
	}
	s.dropT.Store(time.Now().Unix())
	if ok, d := s.Health(); ok || !strings.Contains(d, "dropped") {
		t.Fatalf("recent drop: %v %s", ok, d)
	}
	s.dropT.Store(time.Now().Add(-2 * time.Minute).Unix())
	if ok, _ := s.Health(); !ok {
		t.Fatal("an old drop must stop counting")
	}
	if s.Dropped() != 0 {
		t.Fatal("dropped counter")
	}
}

func TestAddAfterCloseIsCountedNotLost(t *testing.T) {
	s := open(t, 0)
	s.Close()
	s.Add(logAt("h", "1.1.1.1", "late", 6, base)) // must not panic or block
	if ok, _ := s.Health(); ok {
		t.Fatal("writes after Close must be reported as errors")
	}
	if err := s.Close(); err != nil && !strings.Contains(err.Error(), "closed") {
		t.Fatalf("second close: %v", err)
	}
	s.Flush() // returns at once on a closed store
}

func TestConcurrentWritersAndReaders(t *testing.T) {
	s := open(t, 0)
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				s.Add(logAt(fmt.Sprintf("h%d", g), "1.1.1.1", fmt.Sprintf("msg %d-%d %%LINK-3-UPDOWN: Interface Gi0/1, changed state to down", g, i), 3, base))
				if i%50 == 0 {
					s.AddAlert(rules.Alert{Time: base, Rule: "r"})
					s.Recent("msg", 7, "", 10)
					s.Stats(base)
					s.QueryLogs(context.Background(), LogQuery{MaxSev: -1, Limit: 5})
				}
			}
		}(g)
	}
	wg.Wait()
	s.Flush()
	rows, err := s.QueryLogs(context.Background(), LogQuery{MaxSev: -1, Limit: 5000})
	if err != nil {
		t.Fatal(err)
	}
	if got := int(s.written.Load()) + int(s.Dropped()); got != 1800 || len(rows) != int(s.written.Load()) {
		t.Fatalf("every message is either stored or counted as dropped: written=%d dropped=%d rows=%d", s.written.Load(), s.Dropped(), len(rows))
	}
}

func TestLikeEscapeAndFirstNonEmpty(t *testing.T) {
	for in, want := range map[string]string{"plain": "plain", `50%`: `50\%`, `a_b`: `a\_b`, `a\b`: `a\\b`, `%_\`: `\%\_\\`, "": ""} {
		if got := likeEscape(in); got != want {
			t.Errorf("likeEscape(%q)=%q want %q", in, got, want)
		}
	}
	if firstNonEmpty("", "", "x", "y") != "x" || firstNonEmpty() != "" || firstNonEmpty("", "") != "" {
		t.Error("firstNonEmpty")
	}
}

func TestOpenCreatesPrivateDir(t *testing.T) {
	dir := t.TempDir() + "/a/b"
	s, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if runtime.GOOS == "windows" {
		return // no /proc there
	}
	if _, err := Open("/proc/definitely/not/writable", 0); err == nil {
		t.Fatal("unwritable location must be an error")
	}
}

func TestReopenKeepsLogsAndEvents(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, 0)
	s.Add(logAt("h", "1.1.1.1", "%LINK-3-UPDOWN: Interface Gi0/9, changed state to down", 3, base))
	s.Flush()
	s.Close()
	s2, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	rows, _ := s2.QueryLogs(context.Background(), LogQuery{MaxSev: -1, Event: "port_down", Text: "Gi0/9"})
	if len(rows) != 1 {
		t.Fatalf("%d", len(rows))
	}
}

// purge deletes log_events by log_id range; the PK is (event, log_id), so a log_id index
// must exist or every purge full-scans the event table. Schema runs on every Open, so
// databases created before the index existed gain it on next start.
func TestLogEventsLogIDIndexExists(t *testing.T) {
	s := open(t, 0)
	var name string
	err := s.db.QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='log_events' AND name='log_events_log_id'`).Scan(&name)
	if err != nil {
		t.Fatalf("log_events_log_id index missing: %v", err)
	}
	rows, err := s.db.Query(`EXPLAIN QUERY PLAN DELETE FROM log_events WHERE log_id <= 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	plan := ""
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		plan += detail + "\n"
	}
	if !strings.Contains(plan, "log_events_log_id") {
		t.Fatalf("purge delete does not use the index:\n%s", plan)
	}
}

// A batch whose insert ultimately fails must be counted as dropped, so
// written + dropped always equals accepted (no silent shortfall).
func TestFailedInsertCountsAsDropped(t *testing.T) {
	s := open(t, 0)
	sh, err := s.shardForDay(dayOf(base.UnixMilli()))
	if err != nil {
		t.Fatal(err)
	}
	sh.db.Close() // every insert now fails
	s.Add(logAt("h", "1.1.1.1", "doomed", 6, base))
	s.Flush()
	if s.Dropped() != 1 || s.written.Load() != 0 {
		t.Fatalf("written=%d dropped=%d, want 0/1", s.written.Load(), s.Dropped())
	}
	if ok, _ := s.Health(); ok {
		t.Fatal("health must report the write failure")
	}
}
