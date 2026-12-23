package rules

import (
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// Regression tests for the transplanted match reporting: ProcessWithMatches
// push statuses, rule numbering (including disabled rules), matched keywords,
// and MatchDetails. Every hit is reported; nothing is merged or held back
// beyond the rule's own count/cooldown/shadow/absent settings.

func transplantEngine(t *testing.T, rs []Rule) *Engine {
	t.Helper()
	e := NewEngine()
	if err := e.Load(rs); err != nil {
		t.Fatal(err)
	}
	return e
}

func transplantMsg(line string, at time.Time) syslog.Message {
	return syslog.Parse(line, "10.0.0.1", at)
}

const transplantLine = "<187>Dec 22 11:00:00 core-sw1 %BGP-3-ADJCHANGE: neighbor 10.0.0.2 Down"

// A count rule reports threshold (with progress) until it fires as pending,
// then cooldown while its explicit cooldown runs, then pending again.
func TestProcessWithMatchesThresholdPendingCooldown(t *testing.T) {
	e := transplantEngine(t, []Rule{
		{Enabled: true, Name: "bgp-flap", Match: `(?i)BGP.*Down`, Count: 3,
			Window: Duration(5 * time.Minute), Cooldown: Duration(10 * time.Minute)},
	})
	t0 := time.Now()
	steps := []struct {
		at       time.Duration
		alerts   int
		status   string
		detailIn string
	}{
		{0, 0, "threshold", "1/3"},
		{10 * time.Second, 0, "threshold", "2/3"},
		{20 * time.Second, 1, "pending", ""},
		{30 * time.Second, 0, "cooldown", "9m50s"},
		{5 * time.Minute, 0, "cooldown", "5m20s"},
		// After the cooldown the window has slid past the old hits, so the
		// count starts over and the third fresh hit fires as pending again.
		{10*time.Minute + 30*time.Second, 0, "threshold", "1/3"},
		{10*time.Minute + 40*time.Second, 0, "threshold", "2/3"},
		{10*time.Minute + 50*time.Second, 1, "pending", ""},
	}
	for i, st := range steps {
		alerts, matches := e.ProcessWithMatches(transplantMsg(transplantLine, t0.Add(st.at)))
		if len(alerts) != st.alerts {
			t.Fatalf("step %d: want %d alerts, got %d", i, st.alerts, len(alerts))
		}
		if len(matches) != 1 {
			t.Fatalf("step %d: every hit must be reported, got %+v", i, matches)
		}
		m := matches[0]
		if m.Index != 1 || m.Rule != "bgp-flap" || m.PushStatus != st.status {
			t.Fatalf("step %d: want status %q, got %+v", i, st.status, m)
		}
		if st.detailIn != "" && !strings.Contains(m.PushDetail, st.detailIn) {
			t.Fatalf("step %d: detail %q must mention %q", i, m.PushDetail, st.detailIn)
		}
		if st.status == "pending" && m.PushDetail != "" {
			t.Fatalf("step %d: pending is resolved by the caller, detail must start empty: %+v", i, m)
		}
	}
}

// With no cooldown configured every firing is pending: hits are never merged
// or held by default.
func TestProcessWithMatchesNoCooldownEveryHitPending(t *testing.T) {
	e := transplantEngine(t, []Rule{
		{Enabled: true, Name: "bgp", Match: `(?i)BGP.*Down`},
	})
	t0 := time.Now()
	for i := 0; i < 3; i++ {
		alerts, matches := e.ProcessWithMatches(transplantMsg(transplantLine, t0.Add(time.Duration(i)*time.Second)))
		if len(alerts) != 1 || len(matches) != 1 || matches[0].PushStatus != "pending" {
			t.Fatalf("hit %d must fire and report pending: alerts=%+v matches=%+v", i, alerts, matches)
		}
	}
}

// A shadow rule still produces its (record-only) alert, and the match says
// shadow with the rule's mode and severity attached.
func TestProcessWithMatchesShadow(t *testing.T) {
	e := transplantEngine(t, []Rule{
		{Enabled: true, Name: "trial", Mode: "shadow", Severity: "info", Match: `(?i)BGP.*Down`},
	})
	t0 := time.Now()
	for i := 0; i < 2; i++ {
		alerts, matches := e.ProcessWithMatches(transplantMsg(transplantLine, t0.Add(time.Duration(i)*time.Minute)))
		if len(alerts) != 1 || !alerts[0].Shadow {
			t.Fatalf("shadow hit %d must record a shadow alert: %+v", i, alerts)
		}
		if len(matches) != 1 || matches[0].PushStatus != "shadow" ||
			matches[0].Mode != "shadow" || matches[0].Severity != "info" || matches[0].PushDetail == "" {
			t.Fatalf("shadow hit %d match mismatch: %+v", i, matches)
		}
	}
}

// An absent rule reports absent_reset on each hit (no alert), CheckAbsent
// fires once after the silence, and the next hit restarts the timer.
func TestProcessWithMatchesAbsentReset(t *testing.T) {
	e := transplantEngine(t, []Rule{
		{Enabled: true, Name: "heartbeat", Match: `heartbeat ok`, Absent: Duration(10 * time.Minute)},
	})
	t0 := time.Now()
	line := "<190>Dec 22 11:00:00 app1 heartbeat ok"
	alerts, matches := e.ProcessWithMatches(transplantMsg(line, t0))
	if len(alerts) != 0 || len(matches) != 1 || matches[0].PushStatus != "absent_reset" || matches[0].PushDetail == "" {
		t.Fatalf("absent hit must only reset the timer: alerts=%+v matches=%+v", alerts, matches)
	}
	if got := e.CheckAbsent(t0.Add(9 * time.Minute)); len(got) != 0 {
		t.Fatalf("absent must not fire before its interval: %+v", got)
	}
	if got := e.CheckAbsent(t0.Add(11 * time.Minute)); len(got) != 1 || got[0].Rule != "heartbeat" {
		t.Fatalf("absent must fire once after its interval: %+v", got)
	}
	if got := e.CheckAbsent(t0.Add(30 * time.Minute)); len(got) != 0 {
		t.Fatalf("absent must not refire without a new hit: %+v", got)
	}
	// A fresh hit resets again, so the next absence is judged from here.
	if _, matches := e.ProcessWithMatches(transplantMsg(line, t0.Add(31*time.Minute))); len(matches) != 1 || matches[0].PushStatus != "absent_reset" {
		t.Fatalf("hit after absence must reset again: %+v", matches)
	}
	if got := e.CheckAbsent(t0.Add(40 * time.Minute)); len(got) != 0 {
		t.Fatalf("timer must run from the latest hit: %+v", got)
	}
	if got := e.CheckAbsent(t0.Add(42 * time.Minute)); len(got) != 1 {
		t.Fatalf("second absence must fire: %+v", got)
	}
}

// Ratio rules report threshold both while the sample is too small and while
// the ratio is below the bar, then pending once both are satisfied. Base-only
// lines produce neither alerts nor match details.
func TestProcessWithMatchesRatioThresholds(t *testing.T) {
	e := transplantEngine(t, []Rule{
		{Enabled: true, Name: "login-ratio", Match: `login fail`,
			RatioPct: 50, RatioMin: 4, Window: Duration(5 * time.Minute)},
	})
	t0 := time.Now()
	fail := "<188>Dec 22 11:00:00 app1 login fail for bob"
	ok := "<190>Dec 22 11:00:00 app1 login ok for bob"
	steps := []struct {
		line     string
		alerts   int
		status   string // empty means: no match detail at all
		detailIn string
	}{
		{fail, 0, "threshold", "1/4"},   // sample 1 of 4
		{ok, 0, "", ""},                 // denominator only
		{ok, 0, "", ""},                 //
		{ok, 0, "", ""},                 // denominator now 4
		{fail, 0, "threshold", "40.0%"}, // 2/5 below 50%
		{fail, 1, "pending", ""},        // 3/6 reaches 50%
	}
	for i, st := range steps {
		alerts, matches := e.ProcessWithMatches(transplantMsg(st.line, t0.Add(time.Duration(i)*time.Second)))
		if len(alerts) != st.alerts {
			t.Fatalf("step %d: want %d alerts, got %+v", i, st.alerts, alerts)
		}
		if st.status == "" {
			if len(matches) != 0 {
				t.Fatalf("step %d: base-only line must report no match, got %+v", i, matches)
			}
			continue
		}
		if len(matches) != 1 || matches[0].PushStatus != st.status ||
			(st.detailIn != "" && !strings.Contains(matches[0].PushDetail, st.detailIn)) {
			t.Fatalf("step %d: want %q mentioning %q, got %+v", i, st.status, st.detailIn, matches)
		}
	}
}

// Rule numbers keep their position in the configured list: a disabled rule
// still occupies its number, so the enabled rule after it reports index 3.
// The disabled rule itself never fires through the engine.
func TestProcessWithMatchesIndexCountsDisabledRule(t *testing.T) {
	rs := []Rule{
		{Enabled: false, Name: "disabled-bgp", Match: `(?i)BGP.*Down`},
		{Enabled: true, Name: "unrelated", Match: `OSPF`},
		{Enabled: true, Name: "bgp", Match: `(?i)BGP.*Down`},
	}
	e := transplantEngine(t, rs)
	alerts, matches := e.ProcessWithMatches(transplantMsg(transplantLine, time.Now()))
	if len(alerts) != 1 || alerts[0].Rule != "bgp" {
		t.Fatalf("only the enabled rule may fire: %+v", alerts)
	}
	if len(matches) != 1 || matches[0].Index != 3 || matches[0].Rule != "bgp" {
		t.Fatalf("index must count the disabled rule: %+v", matches)
	}
	// Reloading a shorter list renumbers from the new list.
	if err := e.Load([]Rule{{Enabled: true, Name: "bgp", Match: `(?i)BGP.*Down`}}); err != nil {
		t.Fatal(err)
	}
	if _, matches := e.ProcessWithMatches(transplantMsg(transplantLine, time.Now())); len(matches) != 1 || matches[0].Index != 1 {
		t.Fatalf("index must follow the reloaded list: %+v", matches)
	}
}

// Several rules matching one line are each reported, in list order, with
// independent statuses; a drop rule is reported by neither Process nor
// ProcessWithMatches (ShouldDrop owns it).
func TestProcessWithMatchesMultipleRulesAndDrop(t *testing.T) {
	e := transplantEngine(t, []Rule{
		{Enabled: true, Name: "dropper", Mode: "drop", Match: `(?i)BGP`},
		{Enabled: true, Name: "needs-three", Match: `(?i)BGP.*Down`, Count: 3, Window: Duration(5 * time.Minute)},
		{Enabled: true, Name: "immediate", Match: `neighbor`},
	})
	m := transplantMsg(transplantLine, time.Now())
	if !e.ShouldDrop(m) {
		t.Fatal("drop rule must still drop")
	}
	alerts, matches := e.ProcessWithMatches(m)
	if len(alerts) != 1 || alerts[0].Rule != "immediate" {
		t.Fatalf("only the immediate rule fires on the first hit: %+v", alerts)
	}
	if len(matches) != 2 || matches[0].Rule != "needs-three" || matches[0].Index != 2 ||
		matches[0].PushStatus != "threshold" || matches[1].Rule != "immediate" ||
		matches[1].Index != 3 || matches[1].PushStatus != "pending" {
		t.Fatalf("matches must be per-rule, in order, drop excluded: %+v", matches)
	}
	// A line matching nothing reports nothing.
	alerts, matches = e.ProcessWithMatches(transplantMsg("<190>Dec 22 11:00:00 app1 all quiet", time.Now()))
	if len(alerts) != 0 || len(matches) != 0 {
		t.Fatalf("no match must report nothing: alerts=%+v matches=%+v", alerts, matches)
	}
}

// Keywords collect the regex fragments plus module/mnemonic, deduplicated
// case-insensitively.
func TestMatchedKeywordsModuleMnemonicDedupe(t *testing.T) {
	e := transplantEngine(t, []Rule{
		{Enabled: true, Name: "link", Module: "LINEPROTO", Mnemonic: "UPDOWN", Match: `(?i)down`},
	})
	line := "<189>Dec 22 11:00:00 core-sw1 %LINEPROTO-5-UPDOWN: Line protocol on Interface Gi0/1, changed state to down, still Down"
	_, matches := e.ProcessWithMatches(transplantMsg(line, time.Now()))
	if len(matches) != 1 {
		t.Fatalf("want one match, got %+v", matches)
	}
	kw := matches[0].Keywords
	seen := map[string]int{}
	for _, k := range kw {
		seen[strings.ToLower(k)]++
	}
	if seen["down"] != 1 || seen["lineproto"] != 1 || seen["updown"] != 1 || len(kw) != 3 {
		t.Fatalf("keywords must dedupe case-insensitively and include module/mnemonic: %v", kw)
	}
}

// Keyword extraction from field conditions: a regex cond contributes the
// matched fragment, a value cond its value, an exists cond the field value.
func TestMatchedKeywordsFromConds(t *testing.T) {
	rs := []Rule{
		{Enabled: true, Name: "uplink", Conds: []Cond{
			{Field: "interface", Op: "regex", Value: `Gi\d+/\d+`},
			{Field: "state", Op: "eq", Value: "down"},
			{Field: "port_desc", Op: "exists"},
		}},
	}
	m := transplantMsg("<189>Dec 22 11:00:00 core-sw1 %LINEPROTO-5-UPDOWN: Interface Gi0/1 changed state to down", time.Now())
	if m.Fields == nil {
		m.Fields = map[string]string{}
	}
	m.Fields["interface"] = "Gi0/1"
	m.Fields["state"] = "down"
	m.Fields["port_desc"] = "uplink-telecom"
	details, err := MatchDetails(rs, m)
	if err != nil || len(details) != 1 {
		t.Fatalf("MatchDetails: %+v, %v", details, err)
	}
	kw := strings.Join(details[0].Keywords, "|")
	for _, want := range []string{"Gi0/1", "down", "uplink-telecom"} {
		if !strings.Contains(kw, want) {
			t.Fatalf("keywords %q must contain %q", kw, want)
		}
	}
}

// An event rule surfaces the catalog keywords that literally appear in the
// line, so the detail view can highlight why it matched.
func TestMatchedKeywordsFromEvents(t *testing.T) {
	rs := []Rule{{Enabled: true, Name: "port-down", Events: []string{"port_down"}}}
	m := transplantMsg("<189>Dec 22 11:00:00 core-sw1 %LINEPROTO-5-UPDOWN: Line protocol on Interface Gi0/1, changed state to down", time.Now())
	details, err := MatchDetails(rs, m)
	if err != nil || len(details) != 1 {
		t.Fatalf("MatchDetails: %+v, %v (events %v)", details, err, m.Events)
	}
	kw := strings.ToLower(strings.Join(details[0].Keywords, "|"))
	if !strings.Contains(kw, "interface") && !strings.Contains(kw, "line protocol") {
		t.Fatalf("event keywords must name what matched: %v", details[0].Keywords)
	}
}

// Oversized fragments are not keywords, and regex fragments are capped.
func TestMatchedKeywordsCaps(t *testing.T) {
	long := strings.Repeat("x", 100)
	rs := []Rule{{Enabled: true, Name: "long", Match: `x{100}`}}
	details, err := MatchDetails(rs, transplantMsg("<190>Dec 22 11:00:00 app1 "+long, time.Now()))
	if err != nil || len(details) != 1 {
		t.Fatalf("MatchDetails long: %+v, %v", details, err)
	}
	if len(details[0].Keywords) != 0 {
		t.Fatalf("a 100-rune fragment is not a keyword: %v", details[0].Keywords)
	}
	rs = []Rule{{Enabled: true, Name: "many", Match: `(alpha|beta|gamma|delta|epsilon|zeta|eta)`}}
	details, err = MatchDetails(rs, transplantMsg("<190>Dec 22 11:00:00 app1 alpha beta gamma delta epsilon zeta eta", time.Now()))
	if err != nil || len(details) != 1 {
		t.Fatalf("MatchDetails many: %+v, %v", details, err)
	}
	if len(details[0].Keywords) != 5 {
		t.Fatalf("regex keywords must cap at 5: %v", details[0].Keywords)
	}
}

// MatchDetails is a pure preview: it reports disabled and drop rules with
// their numbers/modes, leaves engine counting untouched, and Test() is its
// names-only view in the same order.
func TestMatchDetailsPreviewSemantics(t *testing.T) {
	rs := []Rule{
		{Enabled: false, Name: "disabled-bgp", Match: `(?i)BGP.*Down`},
		{Enabled: true, Name: "dropper", Mode: "drop", Match: `neighbor`},
		{Enabled: true, Name: "bgp", Severity: "critical", Match: `(?i)BGP.*Down`, Count: 2, Window: Duration(5 * time.Minute)},
		{Enabled: true, Name: "unrelated", Match: `OSPF`},
	}
	m := transplantMsg(transplantLine, time.Now())
	details, err := MatchDetails(rs, m)
	if err != nil {
		t.Fatal(err)
	}
	if len(details) != 3 || details[0].Index != 1 || details[1].Index != 2 ||
		details[1].Mode != "drop" || details[2].Index != 3 || details[2].Severity != "critical" {
		t.Fatalf("preview must list every matching rule with number/mode/severity: %+v", details)
	}
	for _, d := range details {
		if d.PushStatus != "" {
			t.Fatalf("preview has no push outcome yet: %+v", d)
		}
	}
	names, err := Test(rs, m)
	if err != nil || strings.Join(names, ",") != "disabled-bgp,dropper,bgp" {
		t.Fatalf("Test must be the names view of MatchDetails: %v, %v", names, err)
	}
	// Previewing must not count toward the engine's threshold.
	e := transplantEngine(t, rs)
	alerts, matches := e.ProcessWithMatches(m)
	if len(alerts) != 0 || len(matches) != 1 || matches[0].PushStatus != "threshold" ||
		!strings.Contains(matches[0].PushDetail, "1/2") {
		t.Fatalf("first real hit must still be 1/2 after previews: alerts=%+v matches=%+v", alerts, matches)
	}
	// No match and invalid rules behave plainly.
	if details, err := MatchDetails(rs, transplantMsg("<190>Dec 22 11:00:00 app1 quiet", time.Now())); err != nil || len(details) != 0 {
		t.Fatalf("no match: %+v, %v", details, err)
	}
	if _, err := MatchDetails([]Rule{{Enabled: true, Name: "bad", Match: `(`}}, m); err == nil {
		t.Fatal("an invalid rule must error in MatchDetails")
	}
	if _, err := Test([]Rule{{Enabled: true, Name: "bad", Match: `(`}}, m); err == nil {
		t.Fatal("an invalid rule must error in Test")
	}
}

func TestMatchDetailsMarksDisabledRules(t *testing.T) {
	m := syslog.Message{Raw: "BGP neighbor Down", Host: "sw1", Source: "10.0.0.1"}
	details, err := MatchDetails([]Rule{
		{Enabled: false, Name: "disabled", Match: `BGP`},
		{Enabled: true, Name: "shadowed", Mode: "shadow", Match: `BGP`},
	}, m)
	if err != nil || len(details) != 2 || !details[0].Disabled || details[1].Disabled || details[1].Mode != "shadow" {
		t.Fatalf("preview must mark disabled rules: %+v, %v", details, err)
	}
}
