package correlate

import (
	"fmt"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

func line(host, text string, at time.Time) *syslog.Message {
	m := syslog.Parse("<187>Dec  4 10:00:00 "+host+" "+text, "10.0.0.1", at)
	return &m
}

// Host names come from the network. One entry was kept for every name ever seen.
func TestCorrelatorForgetsDevices(t *testing.T) {
	c := New(func(rules.Alert) {})
	now := time.Now()
	c.now = func() time.Time { return now }
	for i := range 1000 {
		c.Observe(line(fmt.Sprintf("host%d", i), "app: nothing special", now))
	}
	if len(c.devs) != 0 {
		t.Fatalf("%d devices kept for ordinary logs", len(c.devs))
	}
	c.Observe(line("sw1", "%LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down", now))
	c.Observe(line("sw2", "%SYS-5-RESTART: System restarted", now))
	c.Observe(line("sw3", "%LINK-3-UPDOWN: Interface Gi1/0/1, changed state to up", now))
	if len(c.devs) != 2 {
		t.Fatalf("%d devices, want the two something is known about", len(c.devs))
	}
	c.Tick(now.Add(massWindowSec*time.Second + time.Second))
	if len(c.devs) != 1 {
		t.Fatalf("%d devices after a minute, want the restarted one", len(c.devs))
	}
	c.Tick(now.Add(incidentMin*time.Minute + time.Second))
	if len(c.devs) != 0 {
		t.Fatalf("%d devices left", len(c.devs))
	}
}

// Ports that came back within the minute do not add up to a fault of the whole device.
func TestPortsThatAreBackDoNotCount(t *testing.T) {
	var got []rules.Alert
	c := New(func(a rules.Alert) { got = append(got, a) })
	now := time.Now()
	for i := range boardMin * 2 {
		at := now.Add(time.Duration(i) * time.Second)
		c.Observe(line("sw1", fmt.Sprintf("%%LINK-3-UPDOWN: Interface Gi1/0/%d, changed state to down", i+1), at))
		c.Observe(line("sw1", fmt.Sprintf("%%LINK-3-UPDOWN: Interface Gi1/0/%d, changed state to up", i+1), at))
	}
	if len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	for i := range boardMin {
		c.Observe(line("sw1", fmt.Sprintf("%%LINK-3-UPDOWN: Interface Gi1/0/%d, changed state to down", i+1), now.Add(20*time.Second)))
	}
	if len(got) != 1 || got[0].Rule != "board fault" || len(got[0].Faults) != boardMin || got[0].Faults[0][:14] != "10.0.0.1|sw1 p" {
		t.Fatalf("%+v", got)
	}
}
