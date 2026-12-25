package correlate

import (
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

// A port that goes down ten times: each alert counts all hits in its window, so adding them up gave 55.
func TestDigestCountsEachLineOnce(t *testing.T) {
	for _, c := range []struct {
		name     string
		cooldown time.Duration
		want     string
	}{
		{"every line is an alert", 0, "Aggregated 10 alerts on sw1"},
		{"most lines fall into the pause", 25 * time.Second, "Aggregated 4 alerts, 10 hits on sw1"},
	} {
		eng := rules.NewEngine()
		if err := eng.Load([]rules.Rule{{Enabled: true, Name: "Port down", Match: "changed state to down", Severity: "warning", Count: 1,
			Window: rules.Duration(5 * time.Minute), GroupBy: "host", Cooldown: rules.Duration(c.cooldown)}}); err != nil {
			t.Fatal(err)
		}
		l := newDigestLab(t, time.Hour, time.Hour)
		for i := range 10 {
			m := syslog.Parse("<187>Dec 24 10:00:00 sw1 %LINK-3-UPDOWN: Interface GigabitEthernet1/0/3, changed state to down", "10.0.0.1", digestStart.Add(time.Duration(i)*10*time.Second))
			for _, a := range eng.Process(m) {
				l.agg.Submit(a)
			}
		}
		l.agg.Flush()
		if text := l.next(1).Text; !strings.HasPrefix(text, c.want+" ") && !strings.HasPrefix(text, c.want+"\n") {
			t.Errorf("%s: %q", c.name, strings.SplitN(text, "\n", 2)[0])
		}
	}
}
