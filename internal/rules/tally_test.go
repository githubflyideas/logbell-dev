package rules

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

func TestTallyCountsWithinTheWindow(t *testing.T) {
	var c tally
	const window = 10 * time.Second
	for i := range 20 {
		now := t0.Add(time.Duration(i) * time.Second)
		c.prune(now.Add(-window))
		c.add(now, window)
	}
	if c.n != 11 { // seconds 9 to 19: the edge of the window still counts
		t.Fatalf("counted %d", c.n)
	}
	if c.idle(t0.Add(20*time.Second), 5*time.Second) || !c.idle(t0.Add(30*time.Second), 5*time.Second) {
		t.Fatal("idle")
	}
	c.prune(t0.Add(time.Minute))
	if c.n != 0 || len(c.spans) != 0 || !c.idle(t0, time.Hour) {
		t.Fatalf("%+v", c)
	}
}

// A log storm used to keep one timestamp per line for the length of the window: at 8000 lines a second and
// 24 hours, gigabytes.
func TestTallyStaysSmallInAStorm(t *testing.T) {
	var c tally
	const window = 5 * time.Minute
	for i := range 3_000_000 { // ten minutes at 5000 a second
		now := t0.Add(time.Duration(i) * 200 * time.Microsecond)
		c.prune(now.Add(-window))
		c.add(now, window)
	}
	if len(c.spans) > 1002 {
		t.Fatalf("%d entries", len(c.spans))
	}
	if exact := 1_500_000; c.n > exact+1 || c.n < exact-exact/900 {
		t.Fatalf("counted %d, exactly %d", c.n, exact)
	}
}

// The lines shown with an alert are those that were counted, not older ones from the last time.
func TestSamplesAreFromTheWindow(t *testing.T) {
	e := mustLoad(t, Rule{Enabled: true, Name: "r", Match: "x", Count: 2, Window: Duration(time.Minute)})
	for i, after := range []time.Duration{0, time.Second, time.Hour, time.Hour + time.Second} {
		got := e.Process(at(msg("sw1", "10.0.0.1", 4, nil, nil, fmt.Sprintf("x %d", i)), after))
		if i != 3 {
			continue
		}
		if len(got) != 1 || strings.Join(got[0].Samples, ",") != "x 2,x 3" || got[0].Count != 2 {
			t.Fatalf("%+v", got)
		}
	}
}

func down(host, iface string) syslog.Message {
	return syslog.Parse("<187>Dec  4 10:00:00 "+host+" %LINK-3-UPDOWN: Interface "+iface+", changed state to down", "10.0.0.1", t0)
}

// Only an alert about one occurrence ends when what it names is back. "Four changes in ten minutes" does not.
func TestAlertsSayWhatWentDown(t *testing.T) {
	e := mustLoad(t,
		Rule{Enabled: true, Name: "down", Events: []string{"port_down"}, GroupFields: []string{"interface"}},
		Rule{Enabled: true, Name: "flapping", Events: []string{"port_down", "port_up"}, Count: 2},
		Rule{Enabled: true, Name: "ratio", Events: []string{"port_down"}, RatioPct: 50})
	e.Process(down("sw1", "Gi1/0/1"))
	got := map[string][]string{}
	for _, a := range e.Process(down("sw1", "Gi1/0/1")) {
		got[a.Rule] = a.Faults
	}
	if len(got) != 3 || len(got["down"]) != 1 || got["down"][0] != "10.0.0.1|sw1 port gi1/0/1" || got["flapping"] != nil || got["ratio"] != nil {
		t.Fatalf("%q", got)
	}
}

// A missing log is an incident too, and it ends when the log appears.
func TestAbsentLogEndsItsOwnFault(t *testing.T) {
	e := mustLoad(t, Rule{Enabled: true, Name: "backup", Match: "backup ok", Absent: Duration(time.Hour)})
	line := msg("nas", "10.0.0.5", 6, nil, nil, "backup ok")
	_, ms := e.ProcessWithMatches(at(line, 0))
	missing := e.CheckAbsent(t0.Add(2 * time.Hour))
	if len(ms) != 1 || len(missing) != 1 || len(missing[0].Faults) != 1 || missing[0].Faults[0] != ms[0].Fault || ms[0].Fault == "" {
		t.Fatalf("match %+v, alert %+v", ms, missing)
	}
}

func TestRecoveryIsOnlyBuiltWhenTheRuleAsksForIt(t *testing.T) {
	e := mustLoad(t,
		Rule{Enabled: true, Name: "quiet", Events: []string{"port_down"}},
		Rule{Enabled: true, Name: "loud", Events: []string{"port_down"}, NotifyUp: true},
		Rule{Enabled: false, Name: "off", Events: []string{"port_down"}, NotifyUp: true})
	up := syslog.Parse("<189>Dec  4 10:05:00 sw1 %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to up", "10.0.0.1", t0.Add(5*time.Minute))
	for _, name := range []string{"quiet", "off", "deleted"} {
		if _, ok := e.Recovery(name, "sw1", "sw1", "10.0.0.1", t0, &up); ok {
			t.Errorf("%s must not notify", name)
		}
	}
	a, ok := e.Recovery("loud", "sw1 Gi1/0/1", "sw1", "10.0.0.1", t0, &up)
	if !ok || !a.Recovered || a.Severity != "info" || a.Key != "sw1 Gi1/0/1" || a.Host != "sw1" || a.Addr != "10.0.0.1" ||
		!strings.HasPrefix(a.Text, "sw1 Gi1/0/1: recovered after 5m0s\n") || !strings.Contains(a.Text, "changed state to up") {
		t.Fatalf("%v %+v", ok, a)
	}
}
