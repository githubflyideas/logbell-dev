package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

func TestScanLogsOrderAndTruncation(t *testing.T) {
	s := open(t, 0)
	for i := 0; i < 10; i++ {
		s.Add(logAt("sw1", "10.0.0.1", fmt.Sprintf("line %d", i), 6, base.Add(time.Duration(i)*time.Minute)))
	}
	s.Flush()

	var got []string
	scanned, truncated, err := s.ScanLogs(context.Background(), base.Add(-time.Hour), base.Add(time.Hour), 100,
		func(m syslog.Message) bool { got = append(got, m.Raw); return true })
	if err != nil || truncated || scanned != 10 || len(got) != 10 {
		t.Fatalf("scanned=%d truncated=%v err=%v", scanned, truncated, err)
	}
	for i := 1; i < len(got); i++ {
		if got[i] < got[i-1] {
			t.Errorf("scan must be ascending: %v", got)
			break
		}
	}

	// cap truncation must be reported honestly
	scanned, truncated, err = s.ScanLogs(context.Background(), base.Add(-time.Hour), base.Add(time.Hour), 4,
		func(m syslog.Message) bool { return true })
	if err != nil || !truncated || scanned != 4 {
		t.Errorf("limit: scanned=%d truncated=%v err=%v", scanned, truncated, err)
	}

	// callback stopping early also counts as truncated
	scanned, truncated, _ = s.ScanLogs(context.Background(), base.Add(-time.Hour), base.Add(time.Hour), 100,
		func(m syslog.Message) bool { return false })
	if !truncated || scanned != 1 {
		t.Errorf("early stop: scanned=%d truncated=%v", scanned, truncated)
	}

	// nothing outside the time range is scanned
	scanned, truncated, err = s.ScanLogs(context.Background(), base.Add(2*time.Hour), base.Add(3*time.Hour), 100,
		func(m syslog.Message) bool { return true })
	if err != nil || truncated || scanned != 0 {
		t.Errorf("out of range: scanned=%d truncated=%v err=%v", scanned, truncated, err)
	}
}
