package main

import (
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/correlate"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/store"
	"github.com/githubflyideas/logbell/internal/syslog"
)

// Shadow alerts are only recorded and do not enter the fault-correlation/notification chain; live alerts enter it as usual.
func TestShadowAlertRecordedNotNotified(t *testing.T) {
	st, err := store.Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	eng := rules.NewEngine()
	rs := []rules.Rule{{Enabled: true, Mode: "shadow", Name: "Shadow port", Events: []string{"port_down"}, Cooldown: rules.Duration(time.Second)}}
	if err := eng.Load(rs); err != nil {
		t.Fatal(err)
	}
	var notified []rules.Alert
	smart := correlate.New(func(a rules.Alert) { notified = append(notified, a) })
	h := newHandler(st, nil, eng, smart)
	now := time.Now()
	h(syslog.Parse("<187>Dec  1 10:00:00 sw1 %LINK-3-UPDOWN: Interface Gi0/1, changed state to down", "10.0.0.1", now))
	smart.Tick(now.Add(time.Minute))
	if len(notified) != 0 {
		t.Fatalf("shadow alert must not reach notify chain: %+v", notified)
	}
	alerts := st.Alerts()
	if len(alerts) != 1 || !alerts[0].Shadow || alerts[0].Rule != "Shadow port" {
		t.Fatalf("shadow alert must be recorded: %+v", alerts)
	}

	// after promotion to live, the same log takes the normal chain
	rs[0].Mode = ""
	if err := eng.Load(rs); err != nil {
		t.Fatal(err)
	}
	h(syslog.Parse("<187>Dec  1 10:02:00 sw1 %LINK-3-UPDOWN: Interface Gi0/2, changed state to down", "10.0.0.1", now.Add(2*time.Minute)))
	smart.Tick(now.Add(3 * time.Minute))
	if len(notified) != 1 || notified[0].Shadow {
		t.Fatalf("promoted rule must notify normally: %+v", notified)
	}
}
