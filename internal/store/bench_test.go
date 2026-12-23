package store

import (
	"fmt"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// BenchmarkWriteToDisk measures sustained write-to-disk throughput: Flush every 5000 entries and wait for the writer to really commit before continuing,
// so nothing drops on a full queue and what is measured is the disk exit (logs + full-text index + event table), not the queue entry.
func BenchmarkWriteToDisk(b *testing.B) {
	s, err := Open(b.TempDir(), 0)
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	// every log has a different device, interface and address: the full-text index compresses repeated content well, so repeated data would measure high
	line := func(i int) syslog.Message {
		return syslog.Parse(fmt.Sprintf("<187>Dec  4 10:00:%02d core-sw%d %%LINK-3-UPDOWN: Interface GigabitEthernet%d/0/%d, changed state to down (peer 10.%d.%d.%d, seq %d)",
			i%60, i%300, i%4, i%48, i%250, (i/250)%250, (i/62500)%250, i), fmt.Sprintf("10.0.%d.%d", i%250, i%200), time.Now())
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Add(line(i))
		if i%5000 == 4999 {
			s.Flush()
		}
	}
	s.Flush()
	b.StopTimer()
	if s.Dropped() != 0 {
		b.Fatalf("dropped %d", s.Dropped())
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "lines/s")
}
