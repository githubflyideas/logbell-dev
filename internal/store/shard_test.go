package store

// Acceptance tests (written before the implementation): logs sharded by day.
//   - logs, full-text index and event table go one file per UTC receive date, logs/YYYY-MM-DD.db; the main DB logbell.db keeps only settings data;
//   - log ids increase globally (never repeat or go backwards across days/restarts); ids referenced by paging, details and alerts are unaffected;
//   - queries and statistics merge across days, with results identical to the single-DB case;
//   - expiry cleanup = deleting the whole day file directly;
//   - compatibility: logs in an old-version logbell.db stay queryable as-is, new log ids continue after them; expired rows in the old DB are cleaned as usual.

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

func day(daysAgo int, h int) time.Time {
	n := time.Now().UTC().AddDate(0, 0, -daysAgo)
	return time.Date(n.Year(), n.Month(), n.Day(), h, 0, 0, 0, time.UTC)
}

func addAt(s *Store, line string, t time.Time) {
	s.Add(syslog.Parse(line, "10.0.0.1", t))
}

func shardFiles(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	filepath.WalkDir(filepath.Join(dir, "logs"), func(p string, e os.DirEntry, err error) error {
		if err == nil && !e.IsDir() && strings.HasSuffix(p, ".db") {
			rel, _ := filepath.Rel(filepath.Join(dir, "logs"), p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

func TestShardsOneFilePerWeek(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	utc := func(m, d, h int) time.Time { return time.Date(2026, time.Month(m), d, h, 0, 0, 0, time.UTC) }
	// Mon 11-30 ... Sun 12-06 is one week; Mon 12-07 starts the next
	for _, at := range []time.Time{utc(11, 30, 0), utc(12, 3, 10), utc(12, 6, 23), utc(12, 7, 0), utc(12, 9, 12)} {
		addAt(s, "<190>Dec  4 10:00:00 sw1 hello", at)
	}
	s.Flush()
	s.Close()
	got := shardFiles(t, dir)
	want := []string{"2026/11/2026-11-30.db", "2026/12/2026-12-07.db"}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("shard files = %v, want %v", got, want)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "logbell.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM logs`).Scan(&n)
	if n != 0 {
		t.Fatalf("main DB must no longer store logs, has %d", n)
	}
	// registered as usual after restart (must walk into year/month directories)
	s, err = Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if r, _ := s.QueryLogs(context.Background(), LogQuery{MaxSev: -1, Limit: 100}); len(r) != 5 {
		t.Fatalf("want 5 after restart: %d", len(r))
	}
}

func TestShardsQueryAcrossDays(t *testing.T) {
	s, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for d := 3; d >= 0; d-- {
		addAt(s, "<187>Dec  4 10:00:00 sw"+string(rune('1'+d))+" %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down", day(d, 9))
		addAt(s, "<190>Dec  4 10:00:00 sw1 routine message number two", day(d, 11))
	}
	s.Flush()
	ctx := context.Background()
	all, err := s.QueryLogs(ctx, LogQuery{MaxSev: -1, Limit: 100})
	if err != nil || len(all) != 8 {
		t.Fatalf("want 8 total: %d %v", len(all), err)
	}
	for i := 1; i < len(all); i++ {
		if all[i].ID >= all[i-1].ID || all[i].Received.After(all[i-1].Received) {
			t.Fatalf("want newest first with decreasing ids: %v / %v", all[i-1].ID, all[i].ID)
		}
	}
	// paging across a day boundary: 3 per page, joined they must be exactly all of them, no duplicates or gaps
	var paged []LogRow
	var before int64
	for {
		p, err := s.QueryLogs(ctx, LogQuery{MaxSev: -1, Limit: 3, BeforeID: before})
		if err != nil {
			t.Fatal(err)
		}
		if len(p) == 0 {
			break
		}
		paged = append(paged, p...)
		before = p[len(p)-1].ID
	}
	if len(paged) != 8 {
		t.Fatalf("paging total %d, want 8", len(paged))
	}
	for i := range paged {
		if paged[i].ID != all[i].ID {
			t.Fatalf("paging entry %d id %d, want %d", i, paged[i].ID, all[i].ID)
		}
	}
	if r, _ := s.QueryLogs(ctx, LogQuery{MaxSev: -1, Text: "routine message", Limit: 100}); len(r) != 4 {
		t.Errorf("full-text search across days want 4: %d", len(r))
	}
	if r, _ := s.QueryLogs(ctx, LogQuery{MaxSev: -1, Event: "port_down", Limit: 100}); len(r) != 4 {
		t.Errorf("event filter across days want 4: %d", len(r))
	}
	if r, _ := s.QueryLogs(ctx, LogQuery{MaxSev: -1, Host: "sw3", Limit: 100}); len(r) != 1 {
		t.Errorf("by device want 1: %d", len(r))
	}
	// time range falls only on yesterday
	if r, _ := s.QueryLogs(ctx, LogQuery{MaxSev: -1, From: day(1, 0), To: day(0, 0), Limit: 100}); len(r) != 2 {
		t.Errorf("yesterday want 2: %d", len(r))
	}
}

func TestShardsIDsNeverReusedAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, 0)
	addAt(s, "<190>Dec  4 10:00:00 sw1 first", day(1, 10))
	addAt(s, "<190>Dec  4 10:00:00 sw1 second", day(0, 10))
	s.Flush()
	a, _ := s.QueryLogs(context.Background(), LogQuery{MaxSev: -1, Limit: 10})
	s.Close()
	s, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	addAt(s, "<190>Dec  4 10:00:00 sw1 third", day(0, 12))
	s.Flush()
	b, _ := s.QueryLogs(context.Background(), LogQuery{MaxSev: -1, Limit: 10})
	if len(a) != 2 || len(b) != 3 || b[0].ID <= a[0].ID || b[0].Message.Message != "third" {
		t.Fatalf("ids must keep increasing after restart: before=%v after=%v", ids(a), ids(b))
	}
}

func ids(rs []LogRow) []int64 {
	var o []int64
	for _, r := range rs {
		o = append(o, r.ID)
	}
	return o
}

func TestShardsRetentionDropsWholeFiles(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, 0)
	for d := 30; d >= 0; d-- {
		if d != 10 { // 10 days ago is exactly the cutoff line; different times of day give different results, not tested
			addAt(s, "<190>Dec  4 10:00:00 sw1 hello", day(d, 10))
		}
	}
	s.Flush()
	s.Close()
	before := len(shardFiles(t, dir))
	if before < 5 {
		t.Fatalf("31 days spans at least 5 weeks: %d files", before)
	}
	s, err := Open(dir, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.purge(time.Now())
	cut := time.Now().AddDate(0, 0, -10).UnixMilli()
	wantFiles, wantRows := map[string]bool{}, 0
	for d := 30; d >= 0; d-- {
		if d == 10 {
			continue
		}
		wk := dayOf(day(d, 10).UnixMilli())
		if _, end := dayBounds(wk); end > cut {
			wantFiles[wk] = true
		}
		if day(d, 10).UnixMilli() >= cut { // rows are kept precisely by day, not by whole week
			wantRows++
		}
	}
	got := shardFiles(t, dir)
	if len(got) < len(wantFiles) || len(got) >= before {
		t.Fatalf("after 10-day retention want only %d week files (was %d): %v", len(wantFiles), before, got)
	}
	for _, f := range got {
		if !wantFiles[strings.TrimSuffix(filepath.Base(f), ".db")] {
			t.Errorf("must not keep %s", f)
		}
	}
	if r, _ := s.QueryLogs(context.Background(), LogQuery{MaxSev: -1, Limit: 100}); len(r) != wantRows {
		t.Fatalf("after cleanup want %d left: %d", wantRows, len(r))
	}
}

// After deleting the last shard of a month/year, the empty month and year directories are cleaned too.
func TestShardsRemoveEmptyDirs(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, 0)
	addAt(s, "<190>Dec  4 10:00:00 sw1 old", time.Date(2024, 2, 7, 10, 0, 0, 0, time.UTC))
	addAt(s, "<190>Dec  4 10:00:00 sw1 new", time.Now())
	s.Flush()
	s.Close()
	if _, err := os.Stat(filepath.Join(dir, "logs", "2024", "02")); err != nil {
		t.Fatalf("want 2024/02 directory created: %v", err)
	}
	s, _ = Open(dir, 30)
	defer s.Close()
	s.purge(time.Now())
	if _, err := os.Stat(filepath.Join(dir, "logs", "2024")); !os.IsNotExist(err) {
		t.Fatalf("empty year directory must be deleted: %v", err)
	}
}

// Compatibility: old versions wrote all logs into logbell.db. After upgrade they stay queryable, new log ids continue after them, expired rows in the old DB are cleaned as usual.
func TestShardsLegacySingleDatabase(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "logbell.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	ins := func(t time.Time, raw, ev string) {
		res, err := db.Exec(`INSERT INTO logs(ts,dev_ts,source,input,host,severity,vendor,module,mnemonic,message,raw,fields,events,known) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			t.UnixMilli(), t.UnixMilli(), "10.0.0.9", "udp", "oldsw", 6, "", "", "", raw, raw, "", ev, 1)
		if err != nil {
			panic(err)
		}
		id, _ := res.LastInsertId()
		db.Exec(`INSERT INTO logs_fts(rowid, raw) VALUES(?,?)`, id, raw)
		if ev != "" {
			db.Exec(`INSERT INTO log_events(event, log_id) VALUES('port_down', ?)`, id)
		}
	}
	ins(day(20, 10), "very old legacy line", "")
	ins(day(1, 10), "legacy line yesterday", ",port_down,")
	ins(day(0, 8), "legacy line today", "")
	db.Close()

	s, err := Open(dir, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	addAt(s, "<190>Dec  4 10:00:00 sw1 brand new line", day(0, 9))
	s.Flush()
	s.purge(time.Now())
	r, err := s.QueryLogs(ctx, LogQuery{MaxSev: -1, Limit: 100})
	if err != nil || len(r) != 3 {
		t.Fatalf("expired old-DB rows must be cleaned, 3 left: %d %v", len(r), err)
	}
	if r[0].Message.Message != "brand new line" || r[0].ID <= r[1].ID {
		t.Fatalf("new log id must exceed old DB ids: %v", ids(r))
	}
	if x, _ := s.QueryLogs(ctx, LogQuery{MaxSev: -1, Text: "legacy line yesterday", Limit: 10}); len(x) != 1 {
		t.Errorf("old DB full-text search must hit: %d", len(x))
	}
	if x, _ := s.QueryLogs(ctx, LogQuery{MaxSev: -1, Event: "port_down", Limit: 10}); len(x) != 1 {
		t.Errorf("old DB event filter must hit: %d", len(x))
	}
	if got := shardFiles(t, dir); len(got) != 1 {
		t.Errorf("new logs must have only the current week's shard: %v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "logbell.db")); err != nil {
		t.Fatal(err)
	}
}
