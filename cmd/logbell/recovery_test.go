package main

import (
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/correlate"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/store"
	"github.com/githubflyideas/logbell/internal/syslog"
)

// From the log on the wire to the closed incident, with the recovery announced only by the rule that asks for it.
func TestLogThatSaysItIsBackEndsTheIncident(t *testing.T) {
	st, err := store.Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	eng := rules.NewEngine()
	if err := eng.Load([]rules.Rule{
		{Enabled: true, Name: "Port down", Events: []string{"port_down"}, GroupFields: []string{"interface"}},
		{Enabled: true, Name: "BGP neighbor down", Events: []string{"bgp_down"}, NotifyUp: true},
		{Enabled: true, Name: "Backup missing", Match: "backup finished", Absent: rules.Duration(time.Hour), NotifyUp: true},
	}); err != nil {
		t.Fatal(err)
	}
	var out []rules.Alert
	smart := correlate.New(func(a rules.Alert) {
		if st.PrepareAlert(&a) {
			out = append(out, a)
		}
		st.AddAlert(a)
	})
	h := newHandler(st, nil, eng, smart)
	now := time.Now()
	say := func(after time.Duration, line string) {
		h(syslog.Parse("<189>Dec  4 10:00:00 r1 "+line, "10.0.0.1", now.Add(after)))
	}
	active := func(want int) {
		t.Helper()
		if in := st.ListIncidents("active", 10); len(in) != want {
			t.Fatalf("%d active incidents, want %d: %+v", len(in), want, in)
		}
	}
	say(0, "%LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down")
	say(1*time.Second, "%BGP-5-ADJCHANGE: neighbor 10.9.0.1 Down Interface flap")
	say(2*time.Second, "%BGP-5-ADJCHANGE: neighbor 10.9.0.2 Down Interface flap")
	active(2)
	if len(out) != 3 {
		t.Fatalf("%d alerts: %+v", len(out), out)
	}
	say(3*time.Minute, "%LINK-3-UPDOWN: Interface Gi1/0/1, changed state to up")
	active(1)
	if len(out) != 3 {
		t.Fatalf("the port rule does not ask for recoveries: %+v", out[3:])
	}
	say(3*time.Minute, "%BGP-5-ADJCHANGE: neighbor 10.9.0.1 Up")
	active(1)
	say(4*time.Minute, "%BGP-5-ADJCHANGE: neighbor 10.9.0.2 Up")
	active(0)
	if len(out) != 4 || !out[3].Recovered || out[3].Rule != "BGP neighbor down" || out[3].Key != "r1" {
		t.Fatalf("one recovery when the last neighbour is back: %+v", out[3:])
	}

	say(5*time.Minute, "backup finished")
	for _, a := range eng.CheckAbsent(now.Add(2 * time.Hour)) {
		smart.Submit(a)
	}
	active(1)
	say(3*time.Hour, "backup finished")
	active(0)
	if len(out) != 6 || !out[5].Recovered || out[5].Rule != "Backup missing" {
		t.Fatalf("the missing log appeared: %+v", out[4:])
	}

	// Somebody silenced it: they know, so the recovery is not announced.
	say(4*time.Hour, "%BGP-5-ADJCHANGE: neighbor 10.9.0.1 Down Interface flap")
	at := now.Add(4*time.Hour + time.Minute)
	if _, err := st.AckAlert("BGP neighbor down", "r1", "ops", "", at.Add(time.Hour), at); err != nil {
		t.Fatal(err)
	}
	say(4*time.Hour+30*time.Minute, "%BGP-5-ADJCHANGE: neighbor 10.9.0.1 Up")
	active(0)
	if len(out) != 7 {
		t.Fatalf("%+v", out[7:])
	}
}
