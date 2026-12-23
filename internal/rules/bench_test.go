package rules_test

import (
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/settings"
	"github.com/githubflyideas/logbell/internal/syslog"
)

var samples = []string{
	"<187>Dec  4 10:00:00 core-sw1 %LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down",
	"<188>Dec  4 10:00:00 sw2 %%01IFNET/4/LINK_STATE(l)[1]:The line protocol IP on the interface GigabitEthernet0/0/1 has entered the DOWN state.",
	"<38>Dec  4 10:00:00 web1 sshd[1]: Failed password for admin from 203.0.113.9 port 2222 ssh2",
	`<134>Dec  4 10:00:00 lb1 nginx: 198.51.100.7 - - [04/Dec/2026:10:00:00 +0800] "GET /api/x HTTP/1.1" 502 157 "-" "curl/8"`,
	"<190>Dec  4 10:00:00 fw1 date=2026-12-04 time=10:00:00 devname=FG logid=0100032001 type=event subtype=system level=information msg=ok",
}

// BenchmarkPipeline measures one log line from parsing and event tagging through matching all default rules.
func BenchmarkPipeline(b *testing.B) {
	eng := rules.NewEngine()
	rs := settings.DefaultRules()
	if err := rules.Validate(rs); err != nil {
		b.Fatal(err)
	}
	if err := eng.Load(rs); err != nil {
		b.Fatal(err)
	}
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m := syslog.Parse(samples[i%len(samples)], "10.0.0.1", now)
		eng.Process(m)
	}
}
