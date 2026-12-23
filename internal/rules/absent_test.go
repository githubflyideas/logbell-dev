package rules

import (
	"strings"
	"testing"
	"time"
)

func backupRule() Rule {
	return Rule{Enabled: true, Name: "Backup missing", Match: `backup completed`, Absent: Duration(26 * time.Hour), Severity: "critical"}
}

// "Should have appeared but did not": once seen, alert once if it does not reappear within absent; reappearing restarts the timer.
func TestAbsentRule(t *testing.T) {
	e := mustLoad(t, backupRule())
	m := msg("db01", "10.0.0.6", 6, nil, nil, "backup completed ok")
	if a := e.Process(at(m, 0)); len(a) != 0 {
		t.Fatalf("the hit itself must not alert: %v", a)
	}
	if a := e.CheckAbsent(t0.Add(25 * time.Hour)); len(a) != 0 {
		t.Fatalf("must not alert before the deadline: %v", a)
	}
	a := e.CheckAbsent(t0.Add(27 * time.Hour))
	if len(a) != 1 || a[0].Rule != "Backup missing" || a[0].Key != "db01" || a[0].Host != "db01" || a[0].Addr != "10.0.0.6" || a[0].Severity != "critical" {
		t.Fatalf("should alert once at the deadline: %+v", a)
	}
	for _, w := range []string{"db01", "26 hours", "backup completed ok"} {
		if !strings.Contains(a[0].Text, w) {
			t.Errorf("description should contain %q: %s", w, a[0].Text)
		}
	}
	if a := e.CheckAbsent(t0.Add(30 * time.Hour)); len(a) != 0 {
		t.Fatalf("one absence should alert only once: %v", a)
	}
	// It appeared again: restart the timer; a later absence alerts again.
	e.Process(at(m, 31*time.Hour))
	if a := e.CheckAbsent(t0.Add(40 * time.Hour)); len(a) != 0 {
		t.Fatalf("timer should have restarted: %v", a)
	}
	if a := e.CheckAbsent(t0.Add(58 * time.Hour)); len(a) != 1 {
		t.Fatalf("a second absence should alert again: %v", a)
	}
}

// Each device is timed separately; disabling or deleting the rule stops alerts.
func TestAbsentPerHostAndDisabled(t *testing.T) {
	e := mustLoad(t, backupRule())
	e.Process(at(msg("db01", "10.0.0.6", 6, nil, nil, "backup completed"), 0))
	e.Process(at(msg("db02", "10.0.0.7", 6, nil, nil, "backup completed"), 20*time.Hour))
	a := e.CheckAbsent(t0.Add(27 * time.Hour))
	if len(a) != 1 || a[0].Key != "db01" {
		t.Fatalf("only db01 should time out: %+v", a)
	}
	r := backupRule()
	r.Enabled = false
	if err := e.Load([]Rule{r}); err != nil {
		t.Fatal(err)
	}
	if a := e.CheckAbsent(t0.Add(80 * time.Hour)); len(a) != 0 {
		t.Fatalf("must not alert after disabling: %v", a)
	}
}

// Timed-out state is not removed by GC; renaming or deleting the rule cleans up the old state.
func TestAbsentSurvivesGC(t *testing.T) {
	e := mustLoad(t, backupRule())
	e.Process(at(msg("db01", "10.0.0.6", 6, nil, nil, "backup completed"), 0))
	e.GC(t0.Add(25 * time.Hour))
	if a := e.CheckAbsent(t0.Add(27 * time.Hour)); len(a) != 1 {
		t.Fatalf("GC must not clear pending state: %v", a)
	}
}

func TestAbsentValidate(t *testing.T) {
	for _, c := range []struct {
		d    time.Duration
		want string
	}{{time.Minute, "at least"}, {8 * 24 * time.Hour, "must not exceed"}, {time.Hour, ""}} {
		r := backupRule()
		r.Absent = Duration(c.d)
		err := Validate([]Rule{r})
		if (c.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("absent=%v: %v", c.d, err)
		}
	}
}

// Blank hosts entries: new rules received via the API are rejected; stored legacy data still loads, but blank entries never match, so they cannot match logs with no hostname.
func TestBlankHostsRejectedOnInputOnly(t *testing.T) {
	for _, hs := range [][]string{{""}, {"  "}, {"sw1", ""}, {"\t"}} {
		r := Rule{Enabled: true, Name: "x", Match: "a", Hosts: hs}
		if err := CheckInput([]Rule{r}); err == nil || !strings.Contains(err.Error(), "hosts") {
			t.Errorf("hosts=%q should be rejected: %v", hs, err)
		}
	}
	if err := CheckInput([]Rule{{Enabled: true, Name: "x", Match: "a", Hosts: []string{"sw1", "10.0.0.1"}}}); err != nil {
		t.Errorf("valid hosts should pass: %v", err)
	}
	// Legacy data: loads; a blank entry does not match a log with no hostname.
	e := mustLoad(t, Rule{Enabled: true, Name: "old", Match: "boom", Hosts: []string{""}})
	if a := e.Process(at(msg("", "", 3, nil, nil, "boom"), 0)); len(a) != 0 {
		t.Fatalf("a blank entry must not match a log with no hostname: %v", a)
	}
}

func TestAbsentText(t *testing.T) {
	for d, want := range map[time.Duration]string{5 * time.Minute: "5 minutes", 90 * time.Minute: "90 minutes", time.Hour: "1 hours", 24 * time.Hour: "24 hours", 7 * 24 * time.Hour: "168 hours"} {
		if got := absentText(d); got != want {
			t.Errorf("%v => %q want %q", d, got, want)
		}
	}
}
