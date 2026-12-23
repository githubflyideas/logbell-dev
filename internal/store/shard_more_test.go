package store

// Post-sharding supplementary acceptance: cross-week query merging, scan truncation judgment, disk-guard cleanup branches, statistics summed across shards.

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

func utc(m, d, h int) time.Time { return time.Date(2026, time.Month(m), d, h, 0, 0, 0, time.UTC) }

func openT(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, dir
}

// Scanning proceeds across weeks in ascending time; limit exactly equal to the count is not truncation, more behind it is.
func TestScanLogsAcrossWeeks(t *testing.T) {
	s, _ := openT(t)
	// week A (from 11-30) two entries, week B (from 12-07) three entries
	for i, at := range []time.Time{utc(12, 1, 10), utc(11, 30, 9), utc(12, 8, 1), utc(12, 7, 5), utc(12, 9, 7)} {
		addAt(s, "<190>Dec  4 10:00:00 sw1 line"+string(rune('A'+i)), at)
	}
	s.Flush()
	ctx := context.Background()
	collect := func(from, to time.Time, limit int) (got []string, n int, trunc bool) {
		n, trunc, err := s.ScanLogs(ctx, from, to, limit, func(m syslog.Message) bool {
			got = append(got, m.Received.UTC().Format("01-02T15"))
			return true
		})
		if err != nil {
			t.Fatal(err)
		}
		return got, n, trunc
	}
	got, n, trunc := collect(utc(11, 1, 0), utc(12, 31, 0), 100)
	if strings.Join(got, " ") != "11-30T09 12-01T10 12-07T05 12-08T01 12-09T07" || n != 5 || trunc {
		t.Fatalf("full ascending: %v %d %v", got, n, trunc)
	}
	if _, n, trunc := collect(utc(11, 1, 0), utc(12, 31, 0), 2); n != 2 || !trunc {
		t.Errorf("limit 2 with more behind: n=%d trunc=%v", n, trunc)
	}
	// exactly fills the first week: later weeks still hold logs -> truncated
	if _, n, trunc := collect(utc(11, 1, 0), utc(12, 31, 0), 2); n != 2 || !trunc {
		t.Errorf("first week exactly filled, more behind: n=%d trunc=%v", n, trunc)
	}
	// exactly equals the total: not truncated
	if _, n, trunc := collect(utc(11, 1, 0), utc(12, 31, 0), 5); n != 5 || trunc {
		t.Errorf("limit=total must not truncate: n=%d trunc=%v", n, trunc)
	}
	// time range contains only the second week
	if got, _, _ := collect(utc(12, 7, 0), utc(12, 31, 0), 100); len(got) != 3 {
		t.Errorf("second week only: %v", got)
	}
	// callback returning false stops at once
	cnt := 0
	s.ScanLogs(ctx, utc(11, 1, 0), utc(12, 31, 0), 100, func(syslog.Message) bool { cnt++; return cnt < 2 })
	if cnt != 2 {
		t.Errorf("callback returning false must stop: %d", cnt)
	}
	// limit <= 0 counts as 1
	if _, n, _ := collect(utc(11, 1, 0), utc(12, 31, 0), 0); n != 1 {
		t.Errorf("limit=0 must count as 1: %d", n)
	}
}

func rowsOf(t *testing.T, s *Store) []string {
	t.Helper()
	rs, err := s.QueryLogs(context.Background(), LogQuery{MaxSev: -1, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i := len(rs) - 1; i >= 0; i-- {
		out = append(out, rs[i].Received.UTC().Format("01-02"))
	}
	return out
}

// Disk guard: if the earliest week lies wholly before today, delete the whole file; if the earliest week is the current week, delete only its earliest day; if the earliest is today, delete nothing.
func TestPurgeOldestDayBranches(t *testing.T) {
	now := utc(12, 9, 12) // Wednesday; this week starts 12-07
	t.Run("empty", func(t *testing.T) {
		s, _ := openT(t)
		if lab, err := s.PurgeOldestDay(now, time.UTC); lab != "" || err != nil {
			t.Fatalf("empty DB: %q %v", lab, err)
		}
	})
	t.Run("past week dropped as a file", func(t *testing.T) {
		s, dir := openT(t)
		addAt(s, "<190>Dec  4 10:00:00 sw1 old", utc(12, 1, 8))
		addAt(s, "<190>Dec  4 10:00:00 sw1 new", utc(12, 8, 8))
		s.Flush()
		lab, err := s.PurgeOldestDay(now, time.UTC)
		if err != nil || lab != "2026-11-30 (week starting)" {
			t.Fatalf("label: %q %v", lab, err)
		}
		if got := shardFiles(t, dir); len(got) != 1 || !strings.Contains(got[0], "2026-12-07") {
			t.Fatalf("only the current week's file must remain: %v", got)
		}
		if got := rowsOf(t, s); len(got) != 1 || got[0] != "12-08" {
			t.Fatalf("remaining logs: %v", got)
		}
	})
	t.Run("current week drops oldest day only", func(t *testing.T) {
		s, _ := openT(t)
		for _, at := range []time.Time{utc(12, 7, 3), utc(12, 7, 20), utc(12, 8, 9), utc(12, 9, 9)} {
			addAt(s, "<190>Dec  4 10:00:00 sw1 x", at)
		}
		s.Flush()
		if lab, err := s.PurgeOldestDay(now, time.UTC); err != nil || lab != "2026-12-07" {
			t.Fatalf("first time: %q %v", lab, err)
		}
		if got := rowsOf(t, s); strings.Join(got, " ") != "12-08 12-09" {
			t.Fatalf("12-07 whole day must be deleted: %v", got)
		}
		if lab, err := s.PurgeOldestDay(now, time.UTC); err != nil || lab != "2026-12-08" {
			t.Fatalf("second time: %q %v", lab, err)
		}
		// the earliest remaining day is today: nothing more may be deleted
		if lab, err := s.PurgeOldestDay(now, time.UTC); err != nil || lab != "" {
			t.Fatalf("earliest is today, nothing must be deleted: %q %v", lab, err)
		}
		if got := rowsOf(t, s); len(got) != 1 || got[0] != "12-09" {
			t.Fatalf("today's logs must be kept: %v", got)
		}
	})
}

// Single DB left by an old version: the disk guard deletes the earliest day by local date, keeping today.
func TestPurgeOldestDayLegacy(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "logbell.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{utc(12, 1, 8), utc(12, 1, 9), utc(12, 9, 8)} {
		res, err := db.Exec(`INSERT INTO logs(ts,dev_ts,source,input,host,severity,vendor,module,mnemonic,message,raw,fields,events,known) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			at.UnixMilli(), at.UnixMilli(), "10.0.0.9", "udp", "oldsw", 6, "", "", "", "m", "m", "", "", 1)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		db.Exec(`INSERT INTO logs_fts(rowid, raw) VALUES(?,?)`, id, "m")
	}
	db.Close()
	s, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := utc(12, 9, 12)
	if lab, err := s.PurgeOldestDay(now, time.UTC); err != nil || lab != "2026-12-01" {
		t.Fatalf("old DB earliest day: %q %v", lab, err)
	}
	if got := rowsOf(t, s); len(got) != 1 || got[0] != "12-09" {
		t.Fatalf("12-01 two entries must be deleted, today kept: %v", got)
	}
	if lab, err := s.PurgeOldestDay(now, time.UTC); err != nil || lab != "" {
		t.Fatalf("earliest is today: %q %v", lab, err)
	}
	// Once the old DB is emptied it leaves the shard list: new logs then write as usual
	addAt(s, "<190>Dec  4 10:00:00 sw1 after", utc(12, 9, 13))
	s.Flush()
	if got := rowsOf(t, s); len(got) != 2 {
		t.Fatalf("old DB and new shard queried together: %v", got)
	}
}

// Unrelated files in the shard directory are not treated as shards and do not affect startup.
func TestLoadShardsIgnoresJunk(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	addAt(s, "<190>Dec  4 10:00:00 sw1 hello", utc(12, 8, 3))
	s.Flush()
	s.Close()
	for _, name := range []string{"readme.txt", "2026-12-07.db.bak", "x.db"} {
		if err := os.WriteFile(filepath.Join(dir, "logs", name), []byte("junk"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "logs", "2026", "notes"), 0o700); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir, 0)
	if err != nil {
		t.Fatalf("must open despite unrelated files: %v", err)
	}
	defer s2.Close()
	if got := rowsOf(t, s2); len(got) != 1 {
		t.Fatalf("log must be present: %v", got)
	}
	if s2.Retention() != 0 {
		t.Errorf("retention days must be 0: %d", s2.Retention())
	}
}
