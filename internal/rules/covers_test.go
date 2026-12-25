package rules

import (
	"math/rand"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

func TestCovers(t *testing.T) {
	sev := func(n int) *int { return &n }
	min := func(n int) Duration { return Duration(time.Duration(n) * time.Minute) }
	word := func(field, op, value string) []Cond { return []Cond{{Field: field, Op: op, Value: value}} }
	for _, c := range []struct {
		name string
		r, o Rule
		want bool
	}{
		{"the same fault", Rule{Events: []string{"port_down"}}, Rule{Events: []string{"port_down"}}, true},
		{"one of several faults", Rule{Events: []string{"port_down", "bgp_down"}}, Rule{Events: []string{"bgp_down"}}, true},
		{"a fault more than the other rule knows", Rule{Events: []string{"port_down"}}, Rule{Events: []string{"port_down", "bgp_down"}}, false},
		{"another fault", Rule{Events: []string{"port_down"}}, Rule{Events: []string{"bgp_down"}}, false},
		{"all devices include one device", Rule{Events: []string{"port_down"}}, Rule{Events: []string{"port_down"}, Hosts: []string{"sw1"}}, true},
		{"one device is not all devices", Rule{Events: []string{"port_down"}, Hosts: []string{"sw1"}}, Rule{Events: []string{"port_down"}}, false},
		{"a word narrows a fault", Rule{Events: []string{"port_down"}}, Rule{Events: []string{"port_down"}, Conds: word("raw", "contains", "uplink")}, true},
		{"a word the new rule does not ask for", Rule{Events: []string{"port_down"}, Conds: word("raw", "contains", "uplink")}, Rule{Events: []string{"port_down"}}, false},
		{"a longer text contains the shorter one", Rule{Conds: word("raw", "contains", "Failed")}, Rule{Conds: word("raw", "contains", "login failed")}, true},
		{"a shorter text does not contain the longer one", Rule{Conds: word("raw", "contains", "login failed")}, Rule{Conds: word("raw", "contains", "failed")}, false},
		{"the same text in another field", Rule{Conds: word("message", "contains", "failed")}, Rule{Conds: word("raw", "contains", "failed")}, false},
		{"any of several words is not certain", Rule{Logic: "any", Conds: []Cond{{Field: "raw", Op: "contains", Value: "a"}, {Field: "raw", Op: "contains", Value: "b"}}}, Rule{Conds: word("raw", "contains", "a")}, false},
		{"a severity floor", Rule{Match: "x", MaxSeverity: sev(3)}, Rule{Match: "x"}, false},
		{"a stricter severity floor", Rule{Match: "x", MaxSeverity: sev(4)}, Rule{Match: "x", MaxSeverity: sev(3)}, true},
		{"an exception of the other rule", Rule{Match: "x", Exclude: "y"}, Rule{Match: "x"}, false},
		{"the module in another case", Rule{Module: "BGP"}, Rule{Module: "bgp"}, true},
		{"the first time includes the third time", Rule{Match: "x"}, Rule{Match: "x", Count: 3, Window: min(5)}, true},
		{"the third time is later than the first", Rule{Match: "x", Count: 3, Window: min(5)}, Rule{Match: "x"}, false},
		{"a longer window", Rule{Match: "x", Count: 3, Window: min(10)}, Rule{Match: "x", Count: 3, Window: min(5)}, true},
		{"a shorter window", Rule{Match: "x", Count: 3, Window: min(1)}, Rule{Match: "x", Count: 3, Window: min(5)}, false},
		{"counted per source address", Rule{Match: "x", Count: 3, Window: min(5), GroupFields: []string{"src_ip"}}, Rule{Match: "x", Count: 3, Window: min(5)}, false},
		{"a rule about silence", Rule{Match: "x", Absent: min(60)}, Rule{Match: "x"}, false},
		{"a rule that drops logs", Rule{Match: "x", Mode: "drop"}, Rule{Match: "x"}, false},
		{"a proportion", Rule{Match: "x", RatioPct: 50}, Rule{Match: "x"}, false},
	} {
		if got := Covers(c.r, c.o); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// Someone who is told "another rule reports this already" may not create the rule, so a wrong yes would lose alerts:
// whenever Covers says yes, every log the new rule matches must be matched by the old one too.
func TestCoversIsNeverWrong(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	pick := func(from ...string) string { return from[rng.Intn(len(from))] }
	some := func(from ...string) (out []string) {
		for _, v := range from {
			if rng.Intn(3) == 0 {
				out = append(out, v)
			}
		}
		return
	}
	random := func() Rule {
		r := Rule{Enabled: true, Events: some("port_down", "login_fail", "bgp_down"), Hosts: some("sw1", "sw2"), Logic: pick("", "any", "all")}
		for n := rng.Intn(3); n > 0; n-- {
			r.Conds = append(r.Conds, Cond{Field: pick("raw", "host"), Op: pick("contains", "eq", "ne", "prefix", "ncontains"), Value: pick("sw", "sw1", "down", "gi0/1, changed", "Failed", "failed password")})
		}
		if rng.Intn(4) == 0 {
			r.Match = pick("down", "root")
		}
		if rng.Intn(5) == 0 {
			r.Exclude = pick("Gi0/2", "root")
		}
		if rng.Intn(5) == 0 {
			n := rng.Intn(7)
			r.MaxSeverity = &n
		}
		return r
	}
	var logs []syslog.Message
	for _, host := range []string{"sw1", "sw2", "db01"} {
		for _, text := range []string{"%LINK-3-UPDOWN: Interface Gi0/1, changed state to down", "%LINK-3-UPDOWN: Interface Gi0/2, changed state to down",
			"%BGP-5-ADJCHANGE: neighbor 10.0.0.2 Down", "sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2", "sshd[1]: session opened"} {
			for _, pri := range []string{"<187>", "<190>"} {
				logs = append(logs, parse(pri+"Dec  4 10:00:00 "+host+" "+text))
			}
		}
	}
	yes, hits := 0, 0
	for i := 0; i < 60000; i++ {
		old, new := random(), random()
		if !Covers(old, new) {
			continue
		}
		old.Name, new.Name = "old", "new"
		if Validate([]Rule{old, new}) != nil {
			continue
		}
		yes++
		for _, m := range logs {
			got, err := Test([]Rule{old, new}, m)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) == 1 && got[0] == "new" {
				t.Fatalf("%+v is said to cover %+v, but misses %q", old, new, m.Raw)
			}
			hits += len(got) / 2
		}
	}
	if yes < 200 || hits < 200 {
		t.Fatalf("only %d pairs and %d matching logs checked", yes, hits)
	}
}

// The words someone picks from a log can be in the part that is not in "message": the program or the %MODULE header.
func TestRawConditionSeesTheWholeLine(t *testing.T) {
	m := parse("<187>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface Gi0/1, changed state to down")
	for value, want := range map[string]bool{"%LINK-3-UPDOWN": true, "%link-3-updown: interface": true, "changed state to DOWN": true, "(link|down)": false} {
		got, err := Test([]Rule{{Enabled: true, Name: "r", Conds: []Cond{{Field: "raw", Op: "contains", Value: value}}}}, m)
		if err != nil || (len(got) == 1) != want {
			t.Errorf("%q: %v %v, want a match: %v", value, got, err, want)
		}
	}
	if s := Suggest(m); s.Message != m.Message || s.Message == "" {
		t.Errorf("the suggestion carries the text to pick words from: %q", s.Message)
	}
}
