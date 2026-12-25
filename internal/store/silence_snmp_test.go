package store

import (
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// A device that has stopped sending syslog is still silent when the port monitor reports something
// about it, and a device that never sent any is not a log source.
func TestPortMonitorLogsDoNotHideASilentSource(t *testing.T) {
	st := open(t, 0)
	now := time.Now()
	add := func(at time.Time, source, host, input string) {
		st.Add(syslog.Message{Received: at, Time: at, Source: source, Host: host, Input: input, Severity: 4, Level: "warning", Message: "x", Raw: "x"})
	}
	add(now.Add(-2*time.Hour), "10.0.0.1", "core-1", "udp")
	add(now.Add(-time.Minute), "10.0.0.1", "Core switch", syslog.InputSNMP)
	add(now.Add(-time.Minute), "10.0.0.2", "Access switch", syslog.InputSNMP)
	st.Flush()
	got := st.Sources(now)
	if len(got) != 1 || got[0].Source != "10.0.0.1" || got[0].Host != "core-1" || now.Sub(got[0].LastSeen) < time.Hour {
		t.Fatalf("log sources: %+v", got)
	}
	if err := st.SetSourceThreshold("10.0.0.1", 30); err != nil {
		t.Fatal(err)
	}
	if a := st.SilenceCheck(now); len(a) != 1 || a[0].Recovered || a[0].Host != "core-1" {
		t.Fatalf("silent for two hours: %+v", a)
	}
	add(now, "10.0.0.1", "Core switch", syslog.InputSNMP)
	st.Flush()
	if a := st.SilenceCheck(now.Add(time.Minute)); len(a) != 0 {
		t.Fatalf("still silent, so nothing new to say: %+v", a)
	}
}
