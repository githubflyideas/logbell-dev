package main

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/correlate"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/settings"
	"github.com/githubflyideas/logbell/internal/store"
	"github.com/githubflyideas/logbell/internal/syslog"
)

// BenchmarkHandler measures throughput of one log through the whole handling chain (parse, store, fault correlation, rules), in parallel.
// Timing includes the final Flush, i.e. everything written to disk; lines dropped because writes cannot keep up are reported separately (dropped/op), not counted as throughput.
func BenchmarkHandler(b *testing.B) {
	dir := b.TempDir()
	st, _ := store.Open(dir, 0)
	defer st.Close()
	eng := rules.NewEngine()
	eng.Load(settings.DefaultRules())
	smart := correlate.New(func(rules.Alert) {})
	lines := []string{
		"<187>Dec  4 10:00:00 core-sw%d %%LINK-3-UPDOWN: Interface GigabitEthernet1/0/%d, changed state to down",
		"<190>Dec  4 10:00:00 sw%d %%SYS-6-LOGGINGHOST_STARTSTOP: Logging to host %d started",
		"<38>Dec  4 10:00:00 web%d sshd[1]: Failed password for user%d from 203.0.113.9 port 2222 ssh2",
		"<134>Dec  4 10:00:00 lb%d nginx: 198.51.100.7 - - [04/Dec/2026:10:00:00 +0800] \"GET /api/%d HTTP/1.1\" 200 157 \"-\" \"curl\"",
	}
	h := newHandler(st, nil, eng, smart)
	var n atomic.Int64
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			i := n.Add(1)
			h(syslog.Parse(fmt.Sprintf(lines[i%4], i%50, i%48), "10.0.0.1", time.Now()))
		}
	})
	st.Flush()
	b.StopTimer()
	b.ReportMetric(float64(st.Dropped())/float64(b.N), "dropped/op")
}
