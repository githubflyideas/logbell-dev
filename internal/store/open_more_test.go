package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Data directory is not a directory, or the main DB location is taken by a directory: return an error, no panic, existing content untouched.
func TestOpenFailsCleanly(t *testing.T) {
	base := t.TempDir()
	file := filepath.Join(base, "afile")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(filepath.Join(file, "sub"), 0); err == nil {
		s.Close()
		t.Fatal("parent being a regular file must error")
	}
	dir := filepath.Join(base, "data")
	if err := os.MkdirAll(filepath.Join(dir, "logbell.db"), 0o700); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dir, 0); err == nil {
		s.Close()
		t.Fatal("main DB path taken by a directory must error")
	}
}

// A shard that cannot open (permissions, corrupt file): startup fails as a whole naming the file; that week of logs must not silently vanish.
func TestOpenFailsOnCorruptShard(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	addAt(s, "<190>Dec  4 10:00:00 sw1 hello", utc(12, 8, 3))
	s.Flush()
	s.Close()
	files := shardFiles(t, dir)
	if len(files) != 1 {
		t.Fatalf("want one shard file: %v", files)
	}
	if err := os.WriteFile(filepath.Join(dir, "logs", files[0]), []byte("this is not a sqlite database at all, just text padding padding padding padding"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s2, err := Open(dir, 0); err == nil {
		s2.Close()
		t.Fatal("a corrupt shard file must not quietly open as an empty DB")
	}
}

// Retention cleanup: expired rows deleted across weeks, fully expired shard files removed, unexpired kept as-is.
func TestRetentionPurgeAcrossShards(t *testing.T) {
	s, dir := openT(t)
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -40)
	mid := now.AddDate(0, 0, -10)
	for _, at := range []time.Time{old, old.Add(time.Hour), mid, now.Add(-time.Minute)} {
		addAt(s, "<190>Dec  4 10:00:00 sw1 x", at)
	}
	s.Flush()
	before := len(shardFiles(t, dir))
	if before < 3 {
		t.Fatalf("want at least 3 weeks of shards: %d", before)
	}
	s.retention = 30
	s.purge(now)
	rs, _ := s.QueryLogs(context.Background(), LogQuery{MaxSev: -1, Limit: 100})
	if len(rs) != 2 {
		t.Fatalf("the two from 40 days ago must be cleaned: %d left", len(rs))
	}
	if after := len(shardFiles(t, dir)); after >= before {
		t.Errorf("fully expired shard file must be deleted: %d -> %d", before, after)
	}
}
