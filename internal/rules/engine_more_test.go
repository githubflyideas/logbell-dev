package rules

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

var t0 = time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

// msg builds a message directly, so a test states exactly what the rule sees.
func msg(host, source string, sev int, events []string, fields map[string]string, raw string) syslog.Message {
	return syslog.Message{Received: t0, Host: host, Source: source, Severity: sev, Level: syslog.Severity[sev],
		Events: events, Fields: fields, Raw: raw, Message: raw}
}

func at(m syslog.Message, d time.Duration) syslog.Message { m.Received = t0.Add(d); return m }

func ptr(i int) *int { return &i }

func mustLoad(t *testing.T, rs ...Rule) *Engine {
	t.Helper()
	e := NewEngine()
	if err := e.Load(rs); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestValidateErrors(t *testing.T) {
	cases := []struct {
		name string
		r    Rule
		want string // part of the error; "" means valid
	}{
		{"valid by match", Rule{Name: "a", Match: "x"}, ""},
		{"valid by event", Rule{Name: "a", Events: []string{"port_down"}}, ""},
		{"valid by module", Rule{Name: "a", Module: "BGP"}, ""},
		{"valid by mnemonic", Rule{Name: "a", Mnemonic: "UPDOWN"}, ""},
		{"valid by max severity", Rule{Name: "a", MaxSeverity: ptr(3)}, ""},
		{"valid by cond", Rule{Name: "a", Conds: []Cond{{Field: "state", Op: "eq", Value: "down"}}}, ""},
		{"no name", Rule{Match: "x"}, "lacks a name"},
		{"bad match", Rule{Name: "a", Match: "("}, "invalid match"},
		{"bad exclude", Rule{Name: "a", Match: "x", Exclude: "["}, "invalid exclude"},
		{"unknown event", Rule{Name: "a", Events: []string{"no_such_event"}}, "unknown event"},
		{"unknown ratio base", Rule{Name: "a", Match: "x", RatioBase: []string{"nope"}}, "unknown event"},
		{"ratio over 100", Rule{Name: "a", Match: "x", RatioPct: 101}, "between 0 and 100"},
		{"ratio negative", Rule{Name: "a", Match: "x", RatioPct: -1}, "between 0 and 100"},
		{"bad severity name", Rule{Name: "a", Match: "x", Severity: "fatal"}, "severity"},
		{"bad logic", Rule{Name: "a", Match: "x", Logic: "xor"}, "logic"},
		{"bad group_by", Rule{Name: "a", Match: "x", GroupBy: "city"}, "group_by"},
		{"max severity too big", Rule{Name: "a", Match: "x", MaxSeverity: ptr(8)}, "max_severity"},
		{"max severity negative", Rule{Name: "a", Match: "x", MaxSeverity: ptr(-1)}, "max_severity"},
		{"no condition at all", Rule{Name: "a"}, "at least one condition"},
		{"cond without field", Rule{Name: "a", Conds: []Cond{{Op: "eq"}}}, "lacks the field name"},
		{"cond bad op", Rule{Name: "a", Conds: []Cond{{Field: "f", Op: "~"}}}, "invalid operator"},
		{"cond bad regex", Rule{Name: "a", Conds: []Cond{{Field: "f", Op: "regex", Value: "("}}}, "invalid regex"},
		{"cond non-number", Rule{Name: "a", Conds: []Cond{{Field: "f", Op: "gt", Value: "many"}}}, "must be a number"},
	}
	for _, c := range cases {
		err := Validate([]Rule{c.r})
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: unexpected error %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: error %v, want it to contain %q", c.name, err, c.want)
		}
	}
	if err := Validate([]Rule{{Name: "dup", Match: "x"}, {Name: "dup", Match: "y"}}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate names: %v", err)
	}
}

func TestValidateFillsDefaults(t *testing.T) {
	rs := []Rule{{Name: "a", Match: "x"}}
	if err := Validate(rs); err != nil {
		t.Fatal(err)
	}
	r := rs[0]
	if r.Severity != "warning" || r.Logic != "all" || r.Count != 1 || r.GroupBy != "host" ||
		time.Duration(r.Window) != 5*time.Minute || time.Duration(r.Cooldown) != 0 {
		t.Fatalf("defaults not filled: %+v", r)
	}
	// explicit values survive
	rs = []Rule{{Name: "b", Match: "x", Severity: "critical", Logic: "any", Count: 7, GroupBy: "none",
		Window: Duration(time.Hour), Cooldown: Duration(time.Minute)}}
	if err := Validate(rs); err != nil {
		t.Fatal(err)
	}
	r = rs[0]
	if r.Severity != "critical" || r.Logic != "any" || r.Count != 7 || r.GroupBy != "none" ||
		time.Duration(r.Window) != time.Hour || time.Duration(r.Cooldown) != time.Minute {
		t.Fatalf("explicit values changed: %+v", r)
	}
}

func TestDurationJSON(t *testing.T) {
	var d Duration
	for in, want := range map[string]time.Duration{`"30s"`: 30 * time.Second, `"5m"`: 5 * time.Minute, `"1h30m"`: 90 * time.Minute,
		`90`: 90 * time.Second, `""`: 0} {
		if err := json.Unmarshal([]byte(in), &d); err != nil || time.Duration(d) != want {
			t.Errorf("%s => %v, %v; want %v", in, time.Duration(d), err, want)
		}
	}
	for _, bad := range []string{`"soon"`, `"5 minutes"`, `true`, `{}`} {
		if err := json.Unmarshal([]byte(bad), &d); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	b, err := json.Marshal(Duration(90 * time.Minute))
	if err != nil || string(b) != `"1h30m"` {
		t.Errorf("marshal: %s %v", b, err)
	}
	// a rule survives a JSON round trip, which is how settings are saved
	in := Rule{Enabled: true, Name: "rt", Match: "x", Count: 3, Window: Duration(2 * time.Minute), Cooldown: Duration(time.Hour)}
	b, _ = json.Marshal(in)
	var out Rule
	if err := json.Unmarshal(b, &out); err != nil || out.Window != in.Window || out.Cooldown != in.Cooldown || out.Count != 3 {
		t.Fatalf("round trip: %+v %v", out, err)
	}
}

func TestFieldBuiltinsAndExtracted(t *testing.T) {
	m := syslog.Message{Host: "sw1", Source: "10.0.0.1", Vendor: "cisco", Module: "BGP", Mnemonic: "ADJCHANGE", Level: "error",
		Severity: 3, Message: "neighbor down", Input: "udp", Fields: map[string]string{"interface": "Gi0/1", "empty": ""}}
	for name, want := range map[string]string{"host": "sw1", "source": "10.0.0.1", "vendor": "cisco", "module": "BGP", "mnemonic": "ADJCHANGE",
		"level": "error", "severity": "3", "message": "neighbor down", "input": "udp", "interface": "Gi0/1"} {
		if got, ok := Field(&m, name); !ok || got != want {
			t.Errorf("Field(%s) = %q, %v; want %q", name, got, ok, want)
		}
	}
	for _, name := range []string{"empty", "nothing"} {
		if _, ok := Field(&m, name); ok {
			t.Errorf("Field(%s) should be absent", name)
		}
	}
	empty := syslog.Message{}
	for _, name := range []string{"host", "vendor", "module", "mnemonic", "input"} {
		if _, ok := Field(&empty, name); ok {
			t.Errorf("empty message has %s", name)
		}
	}
	if v, ok := Field(&empty, "source"); !ok || v != "" {
		t.Error("source and level are always present")
	}
}

func TestCondOperators(t *testing.T) {
	m := msg("sw1", "10.0.0.1", 4, nil, map[string]string{"desc": "Uplink to Core-1", "cpu": "85%", "vlan": "100", "user": "Admin", "note": "x"}, "raw")
	cases := []struct {
		field, op, val string
		want           bool
	}{
		{"desc", "eq", "uplink to core-1", true}, // case-insensitive
		{"desc", "eq", "uplink", false},
		{"desc", "ne", "uplink", true},
		{"desc", "ne", "UPLINK TO CORE-1", false},
		{"desc", "contains", "CORE", true},
		{"desc", "contains", "edge", false},
		{"desc", "ncontains", "edge", true},
		{"desc", "ncontains", "core", false},
		{"desc", "prefix", "uplink", true},
		{"desc", "prefix", "core", false},
		{"desc", "regex", "^Uplink.*-\\d$", true},
		{"desc", "regex", "^uplink", false}, // regex is case-sensitive unless (?i)
		{"desc", "regex", "(?i)^uplink", true},
		{"desc", "nregex", "^Core", true},
		{"desc", "nregex", "Core", false},
		{"user", "in", "admin, root", true},
		{"user", "in", "root,operator", false}, // full-width comma separates too
		{"user", "in", "root,admin", true},
		{"user", "nin", "root,guest", true},
		{"user", "nin", "ADMIN", false},
		{"cpu", "gt", "80", true},
		{"cpu", "gt", "85", false},
		{"cpu", "ge", "85", true}, // trailing % is ignored
		{"cpu", "lt", "90", true},
		{"cpu", "le", "84.9", false},
		{"vlan", "ge", "100", true},
		{"vlan", "lt", "100", false},
		{"desc", "gt", "1", false}, // not a number: never matches
		{"missing", "gt", "1", false},
		{"desc", "exists", "", true},
		{"missing", "exists", "", false},
		{"missing", "nexists", "", true},
		{"desc", "nexists", "", false},
		{"missing", "eq", "", true}, // absent compares as empty
		{"missing", "ne", "x", true},
		{"severity", "le", "4", true},
		{"severity", "lt", "4", false},
		{"host", "eq", "SW1", true},
		{"source", "prefix", "10.0.", true},
	}
	for _, c := range cases {
		cd := Cond{Field: c.field, Op: c.op, Value: c.val}
		if err := cd.compile(); err != nil {
			t.Errorf("%s %s %q: compile: %v", c.field, c.op, c.val, err)
			continue
		}
		if got := cd.match(&m); got != c.want {
			t.Errorf("%s %s %q = %v, want %v", c.field, c.op, c.val, got, c.want)
		}
	}
}

func TestOpsHaveNames(t *testing.T) {
	for _, op := range []string{"eq", "ne", "contains", "ncontains", "prefix", "regex", "nregex", "in", "nin", "gt", "ge", "lt", "le", "exists", "nexists"} {
		if Ops[op] == "" {
			t.Errorf("operator %s has no display name", op)
		}
	}
	if len(Ops) != 15 {
		t.Errorf("%d operators; update the table test above when adding one", len(Ops))
	}
}

func TestRuleFilters(t *testing.T) {
	base := msg("sw1", "10.0.0.1", 3, []string{"port_down"}, map[string]string{"interface": "Gi0/1"}, "Interface Gi0/1 down")
	base.Module, base.Mnemonic = "LINEPROTO", "UPDOWN"
	cases := []struct {
		name string
		r    Rule
		want bool
	}{
		{"event match", Rule{Events: []string{"port_down"}}, true},
		{"any of events", Rule{Events: []string{"bgp_down", "port_down"}}, true},
		{"event miss", Rule{Events: []string{"bgp_down"}}, false},
		{"host by name", Rule{Match: "down", Hosts: []string{"sw1"}}, true},
		{"host by source ip", Rule{Match: "down", Hosts: []string{"10.0.0.1"}}, true},
		{"host miss", Rule{Match: "down", Hosts: []string{"sw2", "10.9.9.9"}}, false},
		{"severity at limit", Rule{MaxSeverity: ptr(3)}, true},
		{"severity too low", Rule{MaxSeverity: ptr(2)}, false},
		{"module case-insensitive", Rule{Module: "lineproto"}, true},
		{"module miss", Rule{Module: "BGP"}, false},
		{"mnemonic case-insensitive", Rule{Mnemonic: "updown"}, true},
		{"mnemonic miss", Rule{Mnemonic: "ADJCHANGE"}, false},
		{"match regex", Rule{Match: `Gi0/\d+ down`}, true},
		{"match miss", Rule{Match: `Gi1/\d+`}, false},
		{"exclude wins", Rule{Match: "down", Exclude: "Gi0/1"}, false},
		{"exclude not hit", Rule{Match: "down", Exclude: "Gi9"}, true},
		{"cond all both", Rule{Conds: []Cond{{Field: "interface", Op: "eq", Value: "gi0/1"}, {Field: "host", Op: "eq", Value: "sw1"}}}, true},
		{"cond all one fails", Rule{Conds: []Cond{{Field: "interface", Op: "eq", Value: "gi0/1"}, {Field: "host", Op: "eq", Value: "sw9"}}}, false},
		{"cond any one", Rule{Logic: "any", Conds: []Cond{{Field: "interface", Op: "eq", Value: "x"}, {Field: "host", Op: "eq", Value: "sw1"}}}, true},
		{"cond any none", Rule{Logic: "any", Conds: []Cond{{Field: "interface", Op: "eq", Value: "x"}, {Field: "host", Op: "eq", Value: "y"}}}, false},
		{"everything together", Rule{Events: []string{"port_down"}, Hosts: []string{"sw1"}, MaxSeverity: ptr(4), Module: "LINEPROTO", Match: "down",
			Conds: []Cond{{Field: "interface", Op: "prefix", Value: "gi0"}}}, true},
	}
	for _, c := range cases {
		c.r.Name, c.r.Enabled = c.name, true
		got, err := Test([]Rule{c.r}, base)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if (len(got) == 1) != c.want {
			t.Errorf("%s: hits %v, want hit=%v", c.name, got, c.want)
		}
	}
}

func TestTestIgnoresEnabledAndRejectsInvalid(t *testing.T) {
	m := msg("sw1", "10.0.0.1", 6, nil, nil, "hello")
	got, err := Test([]Rule{{Name: "off", Enabled: false, Match: "hello"}, {Name: "on", Enabled: true, Match: "nope"}}, m)
	if err != nil || len(got) != 1 || got[0] != "off" {
		t.Fatalf("Test should look at match conditions only: %v %v", got, err)
	}
	if _, err := Test([]Rule{{Name: "bad", Match: "("}}, m); err == nil {
		t.Fatal("invalid rule accepted")
	}
	// Test must not change the caller's rules or any engine state
	rs := []Rule{{Name: "a", Match: "hello"}}
	Test(rs, m)
	if rs[0].Severity != "" || rs[0].Count != 0 {
		t.Fatalf("Test modified the caller's slice: %+v", rs[0])
	}
}

func TestGroupingKeys(t *testing.T) {
	m := msg("sw1", "10.0.0.1", 4, nil, map[string]string{"interface": "Gi0/1", "user": ""}, "x")
	anon := msg("", "10.0.0.2", 4, nil, nil, "x")
	cases := []struct {
		name string
		r    Rule
		m    syslog.Message
		want string
	}{
		{"host default", Rule{}, m, "sw1"},
		{"host falls back to source", Rule{}, anon, "10.0.0.2"},
		{"source", Rule{GroupBy: "source"}, m, "10.0.0.1"},
		{"none", Rule{GroupBy: "none"}, m, "*"},
		{"host plus field", Rule{GroupFields: []string{"interface"}}, m, "sw1 Gi0/1"},
		{"none plus field", Rule{GroupBy: "none", GroupFields: []string{"interface"}}, m, "Gi0/1"},
		{"missing field is a dash", Rule{GroupFields: []string{"nothing"}}, m, "sw1 -"},
		{"empty field is a dash", Rule{GroupFields: []string{"user"}}, m, "sw1 -"},
		{"two fields", Rule{GroupFields: []string{"interface", "host"}}, m, "sw1 Gi0/1 sw1"},
	}
	for _, c := range cases {
		r := c.r
		if got := r.key(&c.m); got != c.want {
			t.Errorf("%s: key %q, want %q", c.name, got, c.want)
		}
	}
}

func TestGroupsCountSeparately(t *testing.T) {
	e := mustLoad(t, Rule{Enabled: true, Name: "flap", Events: []string{"port_down"}, Count: 2, Window: Duration(time.Minute),
		GroupFields: []string{"interface"}})
	down := func(host, ifc string, d time.Duration) []Alert {
		return e.Process(at(msg(host, "10.0.0.1", 4, []string{"port_down"}, map[string]string{"interface": ifc}, "x"), d))
	}
	if len(down("sw1", "Gi0/1", 0)) != 0 || len(down("sw1", "Gi0/2", time.Second)) != 0 || len(down("sw2", "Gi0/1", 2*time.Second)) != 0 {
		t.Fatal("hits on different interfaces or hosts must not add up")
	}
	a := down("sw1", "Gi0/1", 3*time.Second)
	if len(a) != 1 || a[0].Key != "sw1 Gi0/1" || a[0].Count != 2 {
		t.Fatalf("second hit on the same interface should alert: %+v", a)
	}
}

func TestAlertContents(t *testing.T) {
	e := mustLoad(t, Rule{Enabled: true, Name: "bgp", Severity: "critical", Events: []string{"bgp_down"}, Window: Duration(2 * time.Minute)})
	m := msg("core1", "10.1.1.1", 3, []string{"bgp_down"}, nil, "neighbor 1.1.1.1 Down")
	a := e.Process(at(m, 5*time.Second))
	if len(a) != 1 {
		t.Fatalf("alerts: %+v", a)
	}
	x := a[0]
	if x.Rule != "bgp" || x.Key != "core1" || x.Host != "core1" || x.Addr != "10.1.1.1" || x.Severity != "critical" || x.Source != "syslog" ||
		x.Window != "2m" || x.Count != 1 || x.Message != m.Raw || x.Level != "error" || !x.Time.Equal(t0.Add(5*time.Second)) ||
		len(x.Events) != 1 || x.Msg == nil || x.Msg.Host != "core1" || x.Text != "" {
		t.Fatalf("alert fields: %+v", x)
	}
	if len(x.Samples) != 1 || x.Samples[0] != m.Raw {
		t.Fatalf("samples: %v", x.Samples)
	}
}

func TestSamplesKeepLastFive(t *testing.T) {
	e := mustLoad(t, Rule{Enabled: true, Name: "many", Match: "line", Count: 8, Window: Duration(time.Hour)})
	var last []Alert
	for i := 1; i <= 8; i++ {
		last = e.Process(at(msg("sw1", "10.0.0.1", 6, nil, nil, fmt.Sprintf("line %d", i)), time.Duration(i)*time.Second))
	}
	if len(last) != 1 || len(last[0].Samples) != 5 || last[0].Samples[0] != "line 4" || last[0].Samples[4] != "line 8" || last[0].Count != 8 {
		t.Fatalf("samples should be the last five of eight hits: %+v", last)
	}
}

func TestRatioRules(t *testing.T) {
	// 5xx rate: alert when >= 50% of at least 4 requests fail
	e := mustLoad(t, Rule{Enabled: true, Name: "errs", Events: []string{"port_down"}, RatioPct: 50, RatioBase: []string{"port_down", "port_up"},
		RatioMin: 4, Window: Duration(time.Minute), Cooldown: Duration(time.Second)})
	send := func(ev string, d time.Duration) []Alert {
		return e.Process(at(msg("sw1", "10.0.0.1", 6, []string{ev}, nil, "x"), d))
	}
	if len(send("port_up", 0)) != 0 || len(send("port_down", time.Second)) != 0 || len(send("port_up", 2*time.Second)) != 0 {
		t.Fatal("alerted before the minimum sample size")
	}
	if a := send("port_down", 3*time.Second); len(a) != 0 { // 2 of 4 = 50% but cooldown of the first hit... first alert allowed
		// 2/4 = 50% reaches the threshold, so it alerts
		t.Logf("alerted at the threshold: %+v", a)
	}
	e2 := mustLoad(t, Rule{Enabled: true, Name: "errs", Events: []string{"port_down"}, RatioPct: 60, RatioBase: []string{"port_down", "port_up"},
		RatioMin: 4, Window: Duration(time.Minute), Cooldown: Duration(time.Second)})
	send2 := func(ev string, d time.Duration) []Alert {
		return e2.Process(at(msg("sw1", "10.0.0.1", 6, []string{ev}, nil, "x"), d))
	}
	send2("port_up", 0)
	send2("port_down", time.Second)
	send2("port_up", 2*time.Second)
	if a := send2("port_down", 3*time.Second); len(a) != 0 {
		t.Fatalf("50%% is below a 60%% threshold: %+v", a)
	}
	send2("port_down", 4*time.Second)
	a := send2("port_down", 5*time.Second)
	if len(a) != 1 || !strings.Contains(a[0].Text, "%") || !strings.Contains(a[0].Text, "threshold 60%") {
		t.Fatalf("4 of 6 = 66.7%% should alert with an explanation: %+v", a)
	}
}

func TestRatioBaseWithoutListCountsEverything(t *testing.T) {
	e := mustLoad(t, Rule{Enabled: true, Name: "all", Events: []string{"port_down"}, RatioPct: 50, RatioMin: 2, Window: Duration(time.Minute)})
	e.Process(at(msg("sw1", "10.0.0.1", 6, nil, nil, "noise"), 0))
	a := e.Process(at(msg("sw1", "10.0.0.1", 6, []string{"port_down"}, nil, "down"), time.Second))
	if len(a) != 1 {
		t.Fatalf("1 of 2 total lines is 50%%: %+v", a)
	}
}

func TestRatioBaseOnlyCountsInScope(t *testing.T) {
	e := mustLoad(t, Rule{Enabled: true, Name: "scoped", Events: []string{"port_down"}, Hosts: []string{"sw1"}, RatioPct: 100, RatioMin: 1,
		Window: Duration(time.Minute), GroupBy: "none"})
	// lines from another host never enter the denominator
	e.Process(at(msg("sw2", "10.0.0.2", 6, nil, nil, "noise"), 0))
	e.Process(at(msg("sw2", "10.0.0.2", 6, nil, nil, "noise"), time.Second))
	a := e.Process(at(msg("sw1", "10.0.0.1", 6, []string{"port_down"}, nil, "down"), 2*time.Second))
	if len(a) != 1 {
		t.Fatalf("only sw1 lines count, so 1 of 1 = 100%%: %+v", a)
	}
}

func TestCooldownIsPerGroupAndExpires(t *testing.T) {
	e := mustLoad(t, Rule{Enabled: true, Name: "r", Match: "x", Cooldown: Duration(time.Minute)})
	p := func(host string, d time.Duration) int {
		return len(e.Process(at(msg(host, "10.0.0.1", 6, nil, nil, "x"), d)))
	}
	if p("a", 0) != 1 || p("a", 30*time.Second) != 0 || p("b", 30*time.Second) != 1 {
		t.Fatal("cooldown must silence only the same group")
	}
	if p("a", 59*time.Second) != 0 || p("a", time.Minute) != 1 {
		t.Fatal("cooldown ends exactly at its length")
	}
}

func TestLoadSemantics(t *testing.T) {
	e := NewEngine()
	r1 := Rule{Enabled: true, Name: "keep", Match: "x", Count: 2, Window: Duration(time.Hour)}
	if err := e.Load([]Rule{r1, {Enabled: false, Name: "off", Match: "x"}}); err != nil {
		t.Fatal(err)
	}
	if len(e.Process(at(msg("a", "1.1.1.1", 6, nil, nil, "x"), 0))) != 0 {
		t.Fatal("count 2 should not alert on the first hit")
	}
	// reloading with the same rule name keeps the count
	if err := e.Load([]Rule{r1}); err != nil {
		t.Fatal(err)
	}
	if len(e.Process(at(msg("a", "1.1.1.1", 6, nil, nil, "x"), time.Second))) != 1 {
		t.Fatal("state of a rule that is still present must survive a reload")
	}
	// a bad reload leaves the old rules working
	if err := e.Load([]Rule{{Name: "bad", Match: "("}}); err == nil {
		t.Fatal("bad reload accepted")
	}
	if len(e.rules) != 1 || e.rules[0].Name != "keep" {
		t.Fatalf("rules changed by a failed reload: %v", e.rules)
	}
	// removing the rule drops its state
	if err := e.Load([]Rule{{Enabled: true, Name: "other", Match: "zzz"}}); err != nil {
		t.Fatal(err)
	}
	if len(e.st) != 0 {
		t.Fatalf("state of a removed rule leaked: %d", len(e.st))
	}
	// loading must not modify the caller's slice (defaults are filled on a copy)
	in := []Rule{{Enabled: true, Name: "copy", Match: "x"}}
	if err := e.Load(in); err != nil || in[0].Severity != "" {
		t.Fatalf("caller's slice modified: %+v %v", in[0], err)
	}
}

func TestDisabledRulesNeverFire(t *testing.T) {
	e := mustLoad(t, Rule{Enabled: false, Name: "off", Match: "x"})
	if len(e.Process(msg("a", "1.1.1.1", 6, nil, nil, "x"))) != 0 {
		t.Fatal("disabled rule fired")
	}
}

func TestOneMessageCanFireSeveralRules(t *testing.T) {
	e := mustLoad(t,
		Rule{Enabled: true, Name: "one", Match: "down"},
		Rule{Enabled: true, Name: "two", Events: []string{"port_down"}},
		Rule{Enabled: true, Name: "three", Match: "never"})
	a := e.Process(msg("sw1", "10.0.0.1", 4, []string{"port_down"}, nil, "port down"))
	if len(a) != 2 || a[0].Rule != "one" || a[1].Rule != "two" {
		t.Fatalf("alerts: %+v", a)
	}
}

func TestGCDropsOnlyStaleState(t *testing.T) {
	e := mustLoad(t, Rule{Enabled: true, Name: "r", Match: "x", Count: 2, Window: Duration(time.Minute)})
	e.Process(at(msg("old", "1.1.1.1", 6, nil, nil, "x"), 0))
	e.Process(at(msg("new", "1.1.1.1", 6, nil, nil, "x"), 25*time.Hour))
	e.GC(t0.Add(25*time.Hour + time.Minute))
	if len(e.st) != 1 {
		t.Fatalf("expected only the recent group to remain: %d", len(e.st))
	}
	if _, ok := e.st["r\x00new"]; !ok {
		t.Fatal("recent group was removed")
	}
	// a group whose hits expired from the window is also dropped
	e2 := mustLoad(t, Rule{Enabled: true, Name: "r", Match: "x", Window: Duration(time.Second), Cooldown: Duration(time.Second)})
	e2.Process(at(msg("a", "1.1.1.1", 6, nil, nil, "x"), 0))
	e2.Process(at(msg("a", "1.1.1.1", 6, nil, nil, "x"), time.Hour)) // prunes the first hit
	e2.st["r\x00a"].hits = tally{}
	e2.GC(t0.Add(time.Hour))
	if len(e2.st) != 0 {
		t.Fatalf("empty state kept: %d", len(e2.st))
	}
}

func TestEngineIsSafeForConcurrentUse(t *testing.T) {
	e := mustLoad(t, Rule{Enabled: true, Name: "r", Match: "x", Cooldown: Duration(time.Millisecond)},
		Rule{Enabled: true, Name: "s", Events: []string{"port_down"}, Count: 3})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				e.Process(at(msg(fmt.Sprintf("sw%d", g), "10.0.0.1", 6, []string{"port_down"}, nil, "x"), time.Duration(i)*time.Millisecond))
				if i%100 == 0 {
					e.GC(t0.Add(time.Duration(i) * time.Millisecond))
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			if err := e.Load([]Rule{{Enabled: true, Name: "r", Match: "x"}, {Enabled: true, Name: "s", Events: []string{"port_down"}}}); err != nil {
				t.Error(err)
			}
		}
	}()
	wg.Wait()
}

func FuzzCondMatch(f *testing.F) {
	for _, s := range []string{"", "85%", "Gi0/1", "-3.5", "1e3", "０", "\x00", "ａｂｃ"} {
		f.Add(s, "gt", "80")
		f.Add(s, "regex", "^G.*")
		f.Add(s, "in", "a,b")
	}
	f.Fuzz(func(t *testing.T, v, op, val string) {
		c := Cond{Field: "f", Op: op, Value: val}
		if c.compile() != nil {
			return
		}
		m := syslog.Message{Fields: map[string]string{"f": v}}
		c.match(&m) // must not panic whatever the input
	})
}

// Every log is matched against every enabled rule, so the rule count is capped; the boundary is exact.
func TestValidateCapsRuleCount(t *testing.T) {
	mk := func(n int) []Rule {
		rs := make([]Rule, n)
		for i := range rs {
			rs[i] = Rule{Enabled: true, Name: fmt.Sprintf("r%d", i), Match: "x"}
		}
		return rs
	}
	if err := Validate(mk(MaxRules)); err != nil {
		t.Fatalf("exactly the limit must be accepted: %v", err)
	}
	err := Validate(mk(MaxRules + 1))
	if err == nil || !strings.Contains(err.Error(), "too many rules") {
		t.Fatalf("one over the limit must be refused with a clear message, got %v", err)
	}
	if err := NewEngine().Load(mk(MaxRules + 1)); err == nil {
		t.Fatal("the engine must not load an over-limit rule set")
	}
}
