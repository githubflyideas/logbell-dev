package store

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// With the disk stuck (another connection holds the write lock), long logs are dropped at the byte cap: Add never blocks, and the queue plus the writer's batch stays under the cap;
// once the disk recovers, written + dropped = received.
func TestWriteQueueBoundedByBytesWhenDiskStalls(t *testing.T) {
	s, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const limit = 4 << 20 // small cap for the test; production uses queueBytes
	s.qbytes = syslog.NewBudget(limit)
	msg := func(text string) syslog.Message {
		return syslog.Parse("<14>Dec  4 10:00:00 host app: "+text, "10.0.0.1", time.Now())
	}
	s.Add(msg("first"))
	s.Flush() // create today's shard

	s.shMu.RLock()
	path := s.shards[len(s.shards)-1].path
	s.shMu.RUnlock()
	other, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	conn, err := other.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}

	long := msg(strings.Repeat("z", 8<<10))
	const n = 2000
	start := time.Now()
	for i := 0; i < n; i++ {
		s.Add(long)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Add must never block on a stalled disk, took %v", d)
	}
	if used := s.qbytes.Used(); used > limit {
		t.Fatalf("queued %d bytes while the disk was stalled, limit %d", used, limit)
	}
	if s.Dropped() == 0 {
		t.Fatalf("%d × 8 KB lines exceed a %d MB limit: some must be dropped", n, limit>>20)
	}
	if max := limit/long.Size() + 1; int64(n)-s.Dropped() > max {
		t.Fatalf("kept %d lines in memory, the byte limit allows %d", int64(n)-s.Dropped(), max)
	}

	conn.ExecContext(context.Background(), "ROLLBACK")
	conn.Close()
	s.Flush()
	if got := s.Written() + s.Dropped(); got != n+1 {
		t.Fatalf("written %d + dropped %d != received %d", s.Written(), s.Dropped(), n+1)
	}
	if s.qbytes.Used() != 0 {
		t.Fatalf("all bytes given back once written, used=%d", s.qbytes.Used())
	}
}
