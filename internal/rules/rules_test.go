package rules

import (
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

func TestWindowAndCooldown(t *testing.T) {
	e := NewEngine()
	if err := e.Load([]Rule{
		{Enabled: true, Name: "bgp", Match: `(?i)bgp.*down`, Cooldown: Duration(10 * time.Minute)},
		{Enabled: true, Name: "flap", Module: "LINEPROTO", Match: `down`, Count: 3, Window: Duration(time.Minute), Cooldown: Duration(10 * time.Minute)},
	}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	msg := func(line string, d time.Duration) syslog.Message { return syslog.Parse(line, "10.0.0.1", t0.Add(d)) }

	if a := e.Process(msg("<187>Dec  4 10:00:00 sw1 %BGP-5-ADJCHANGE: neighbor 1.1.1.1 Down", 0)); len(a) != 1 || a[0].Key != "sw1" {
		t.Fatalf("bgp should alert once: %+v", a)
	}
	if a := e.Process(msg("<187>Dec  4 10:00:00 sw1 %BGP-5-ADJCHANGE: neighbor 1.1.1.1 Down", time.Minute)); len(a) != 0 {
		t.Fatal("must not alert again during cooldown")
	}
	flap := "<189>Dec  4 10:00:00 sw2 %LINEPROTO-5-UPDOWN: Line protocol on Interface Gi0/1, changed state to down"
	for i, want := range []int{0, 0, 1, 0} {
		if a := e.Process(msg(flap, time.Duration(i)*10*time.Second)); len(a) != want {
			t.Fatalf("flap %d: want %d alerts, got %d", i+1, want, len(a))
		}
	}
	// Count resets after the window passes
	if a := e.Process(msg(flap, 30*time.Minute)); len(a) != 0 {
		t.Fatal("a single hit outside the window must not alert")
	}
}

func TestLoadInvalid(t *testing.T) {
	e := NewEngine()
	if err := e.Load([]Rule{{Name: "x", Match: "("}}); err == nil {
		t.Fatal("an invalid regex should error")
	}
	if err := e.Load([]Rule{{Name: "x"}}); err == nil {
		t.Fatal("a rule with no conditions should error")
	}
}

func TestDurationString(t *testing.T) {
	for d, want := range map[time.Duration]string{5 * time.Minute: "5m", time.Hour: "1h", 90 * time.Minute: "1h30m", 45 * time.Second: "45s"} {
		if got := Duration(d).String(); got != want {
			t.Errorf("%v => %q, want %q", d, got, want)
		}
	}
}

func TestConds(t *testing.T) {
	rs := []Rule{
		{Enabled: true, Name: "Uplink down", Conds: []Cond{{Field: "port_desc", Op: "contains", Value: "uplink"}, {Field: "state", Op: "eq", Value: "down"},
			{Field: "host", Op: "in", Value: "core-sw1, core-sw2"}}},
		{Enabled: true, Name: "disk", Logic: "any", Conds: []Cond{{Field: "disk.used_pct", Op: "ge", Value: "90"}, {Field: "level", Op: "eq", Value: "crit"}}},
	}
	m := syslog.Parse("<189>Dec  4 10:00:00 core-sw1 %LINEPROTO-5-UPDOWN: Line protocol on Interface Te1/0/1, changed state to down", "1.1.1.1", time.Now())
	m.Fields["port_desc"] = "ISP uplink"
	hits, err := Test(rs, m)
	if err != nil || len(hits) != 1 || hits[0] != "Uplink down" {
		t.Fatalf("hits=%v err=%v", hits, err)
	}
	m.Fields["state"] = "up"
	if hits, _ := Test(rs, m); len(hits) != 0 {
		t.Fatalf("up must not match: %v", hits)
	}
	j := syslog.Parse(`<14>Dec  4 10:00:00 app1 {"level":"info","disk":{"used_pct":93}}`, "1.1.1.1", time.Now())
	if hits, _ := Test(rs, j); len(hits) != 1 || hits[0] != "disk" {
		t.Fatalf("disk rule should match: %v (fields %v)", hits, j.Fields)
	}
	if Validate([]Rule{{Name: "x", Conds: []Cond{{Field: "a", Op: "gt", Value: "abc"}}}}) == nil {
		t.Fatal("a non-numeric comparison value should error")
	}
}

func TestRatioAndGroupFields(t *testing.T) {
	e := NewEngine()
	if err := e.Load([]Rule{
		{Enabled: true, Name: "Login failure ratio", Events: []string{"login_fail"}, RatioPct: 10, RatioBase: []string{"login_fail", "login_ok"}, RatioMin: 20, Count: 1, Window: Duration(5 * time.Minute), Cooldown: Duration(10 * time.Minute)},
		{Enabled: true, Name: "Port flapping", Events: []string{"port_down", "port_up"}, GroupFields: []string{"interface"}, Count: 4, Window: Duration(10 * time.Minute), Cooldown: Duration(10 * time.Minute)},
	}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	line := func(st int) string {
		if st == 502 {
			return `<188>Dec  4 10:00:00 sw1 %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: a] [Source: 1.1.1.1]`
		}
		return `<189>Dec  4 10:00:00 sw1 %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: a] [Source: 1.1.1.1]`
	}
	n := 0
	// 5 failures among the first 19 logins: sample below 20, no alert; after the 20th line the ratio is 25% >= 10%, so it alerts.
	for i := 0; i < 30; i++ {
		st := 200
		if i%4 == 0 {
			st = 502
		}
		a := e.Process(syslog.Parse(line(st), "10.0.0.1", t0.Add(time.Duration(i)*time.Second)))
		if len(a) > 0 {
			if i < 19 {
				t.Fatalf("must not alert with too small a sample (line %d)", i)
			}
			n++
			if a[0].Text == "" {
				t.Error("ratio alert should have description text")
			}
		}
	}
	if n != 1 {
		t.Fatalf("ratio alert should fire exactly once (no repeat during cooldown), got %d", n)
	}
	// Port flapping: counted per port; Gi0/1 flaps 4 times and alerts, Gi0/2 only 2 times and does not.
	flap := func(ifc, st string, d int) []Alert {
		return e.Process(syslog.Parse("<189>Dec  4 10:00:00 sw1 %LINEPROTO-5-UPDOWN: Line protocol on Interface "+ifc+", changed state to "+st, "10.0.0.2", t0.Add(time.Duration(d)*time.Second)))
	}
	got := 0
	for i, st := range []string{"down", "up", "down", "up"} {
		got += len(flap("Gi0/1", st, i))
		if i < 2 {
			got += len(flap("Gi0/2", st, i))
		}
	}
	if got != 1 {
		t.Fatalf("port flapping should alert once, for Gi0/1 only, got %d", got)
	}
}

// No cooldown configured means no silence: two matches, two alerts.
func TestNoCooldownByDefault(t *testing.T) {
	e := NewEngine()
	if err := e.Load([]Rule{{Enabled: true, Name: "r", Match: "boom"}}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	for i := 0; i < 2; i++ {
		a := e.Process(syslog.Parse("<187>Dec  4 10:00:00 sw1 boom", "10.0.0.1", t0.Add(time.Duration(i)*time.Second)))
		if len(a) != 1 {
			t.Fatalf("hit %d must alert (no default cooldown), got %d", i+1, len(a))
		}
	}
	if err := e.Load([]Rule{{Enabled: true, Name: "r", Match: "boom", Cooldown: Duration(-time.Minute)}}); err == nil {
		t.Fatal("negative cooldown must be rejected")
	}
}

// An explicitly set cooldown still silences the same group, and only that
// group; other devices keep alerting.
func TestExplicitCooldownStillSilences(t *testing.T) {
	e := NewEngine()
	if err := e.Load([]Rule{{Enabled: true, Name: "r", Match: "boom", Cooldown: Duration(10 * time.Minute)}}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	hit := func(host string, d time.Duration) int {
		return len(e.Process(syslog.Parse("<187>Dec  4 10:00:00 "+host+" boom", "10.0.0.1", t0.Add(d))))
	}
	if hit("sw1", 0) != 1 || hit("sw1", time.Minute) != 0 {
		t.Fatal("explicit cooldown must silence the same group")
	}
	if hit("sw2", time.Minute) != 1 {
		t.Fatal("explicit cooldown must not silence other groups")
	}
	if hit("sw1", 11*time.Minute) != 1 {
		t.Fatal("alerts resume after the cooldown")
	}
}

func TestProcessWithMatches(t *testing.T) {
	e := NewEngine()
	if err := e.Load([]Rule{
		{Enabled: true, Name: "Rule one", Match: `OTHER`},
		{Enabled: true, Name: "BGP down", Match: `(?i)BGP.*Down`},
	}); err != nil {
		t.Fatal(err)
	}
	m := syslog.Parse("<187>Dec 22 11:00:00 core-sw1 %BGP-3-ADJCHANGE: neighbor 10.0.0.2 Down", "10.0.0.1", time.Now())
	alerts, matches := e.ProcessWithMatches(m)
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(alerts))
	}
	if len(matches) != 1 || matches[0].Index != 2 || matches[0].Rule != "BGP down" {
		t.Fatalf("unexpected matches: %+v", matches)
	}
	if len(matches[0].Keywords) == 0 {
		t.Fatalf("expected matched keywords, got %+v", matches[0])
	}
	if matches[0].PushStatus != "pending" {
		t.Fatalf("fired normal alert must start pending for the caller to resolve, got %q", matches[0].PushStatus)
	}
	// MatchDetails reports the same rule number without touching engine state.
	details, err := MatchDetails([]Rule{
		{Enabled: true, Name: "Rule one", Match: `OTHER`},
		{Enabled: true, Name: "BGP down", Match: `(?i)BGP.*Down`},
	}, m)
	if err != nil || len(details) != 1 || details[0].Index != 2 || len(details[0].Keywords) == 0 {
		t.Fatalf("unexpected MatchDetails: %+v, %v", details, err)
	}
}
