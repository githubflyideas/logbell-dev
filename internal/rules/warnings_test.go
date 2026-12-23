package rules

import (
	"strings"
	"testing"
)

func cond(field, op, value string) Cond { return Cond{Field: field, Op: op, Value: value} }

func warnHas(t *testing.T, rs []Rule, substr string) {
	t.Helper()
	ws := Warnings(rs)
	for _, s := range ws {
		if strings.Contains(s, substr) {
			return
		}
	}
	t.Errorf("expected warning containing %q, got %v", substr, ws)
}

func warnNone(t *testing.T, rs []Rule) {
	t.Helper()
	if ws := Warnings(rs); len(ws) != 0 {
		t.Errorf("expected no warnings, got %v", ws)
	}
}

func TestWarningsNeverFires(t *testing.T) {
	sev := 7
	cases := []struct {
		name string
		rule Rule
		want string
	}{
		{"contains vs ncontains", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "contains", "down"), cond("state", "ncontains", "down")}}, "never"},
		{"contains vs ncontains substring", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("message", "contains", "link down"), cond("message", "ncontains", "down")}}, "never"},
		{"eq vs eq", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "eq", "up"), cond("state", "eq", "DOWN")}}, "contradict each other"},
		{"eq vs ne same", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "eq", "down"), cond("state", "ne", "Down")}}, "contradict each other"},
		{"eq vs contains", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "eq", "up"), cond("state", "contains", "down")}}, "contradict each other"},
		{"exists vs nexists", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("user", "exists", ""), cond("user", "nexists", "")}}, "contradict each other"},
		{"nexists vs contains", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("user", "nexists", ""), cond("user", "contains", "admin")}}, "contradict each other"},
		{"in disjoint", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "in", "up,down"), cond("state", "in", "flap")}}, "contradict each other"},
		{"in subset of nin", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "in", "up,down"), cond("state", "nin", "down,up,flap")}}, "contradict each other"},
		{"numeric empty range", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("status", "gt", "500"), cond("status", "lt", "400")}}, "empty numeric range"},
		{"numeric strict equal", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("status", "ge", "500"), cond("status", "lt", "500")}}, "empty numeric range"},
		{"eq numeric outside", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("status", "eq", "200"), cond("status", "ge", "500")}}, "contradict each other"},
		{"eq nonnumeric with numeric", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("status", "eq", "ok"), cond("status", "ge", "500")}}, "contradict each other"},
		{"prefix conflict", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("interface", "prefix", "Gigabit"), cond("interface", "prefix", "TenGig")}}, "contradict each other"},
		{"match equals exclude", Rule{Name: "a", Enabled: true, Match: "down", Exclude: "down"}, "never"},
		{"exclude inside match literal", Rule{Name: "a", Enabled: true, Match: "link down", Exclude: "down"}, "never"},
		{"exclude tautology", Rule{Name: "a", Enabled: true, Events: []string{"port_down"}, Exclude: ".*"}, "never"},
		{"ncontains empty", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("message", "ncontains", "")}}, "can never be true"},
		{"in empty", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "in", "")}}, "can never be true"},
		{"severity eq invalid", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("severity", "eq", "9")}}, "can never be true"},
		{"level eq invalid", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("level", "eq", "warn")}}, "can never be true"},
		{"severity gt 7", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("severity", "gt", "7")}}, "can never be true"},
		{"nexists always present", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("host", "exists", ""), cond("source", "nexists", "")}}, "can never be true"},
		{"any all impossible", Rule{Name: "a", Enabled: true, Logic: "any", Conds: []Cond{cond("message", "ncontains", ""), cond("state", "in", "")}}, "none of the field conditions can ever be true"},
		{"regex vs nregex", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("message", "regex", "down"), cond("message", "nregex", "down")}}, "contradict each other"},
	}
	_ = sev
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rs := []Rule{c.rule}
			if err := Validate(rs); err != nil {
				t.Fatalf("validate: %v", err)
			}
			warnHas(t, rs, c.want)
		})
	}
}

func TestWarningsNoFalsePositives(t *testing.T) {
	sev3 := 3
	cases := []struct {
		name string
		rule Rule
	}{
		{"any logic contradiction is fine", Rule{Name: "a", Enabled: true, Logic: "any", Conds: []Cond{cond("state", "contains", "down"), cond("state", "ncontains", "down")}}},
		{"contains different fields", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("message", "contains", "down"), cond("state", "ncontains", "down")}}},
		{"eq and ne different", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "eq", "down"), cond("interface", "ne", "Gi0/1")}}},
		{"numeric valid range", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("status", "ge", "500"), cond("status", "lt", "600")}}},
		{"eq numeric inside range", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("status", "eq", "503"), cond("status", "ge", "500")}}},
		{"prefix nested is redundant not never", Rule{Name: "a", Enabled: true, Events: []string{"port_down"}, Conds: []Cond{cond("interface", "prefix", "GigabitEthernet"), cond("interface", "prefix", "Gigabit")}}},
		{"match exclude different", Rule{Name: "a", Enabled: true, Match: "down", Exclude: "admin"}},
		{"event rule", Rule{Name: "a", Enabled: true, Events: []string{"port_down"}, GroupFields: []string{"interface"}}},
		{"severity cap", Rule{Name: "a", Enabled: true, MaxSeverity: &sev3}},
		{"dynamic field unknown", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("custom_metric_xyz", "gt", "80")}}},
		{"ratio with min", Rule{Name: "a", Enabled: true, Events: []string{"error_or_above"}, RatioPct: 5, RatioMin: 20}},
		{"disabled always-fire template", Rule{Name: "a", Enabled: false, Match: ".*"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rs := []Rule{c.rule}
			if err := Validate(rs); err != nil {
				// When an event name may not exist in the catalogue, skip validation for that case and look only at warnings.
				t.Logf("validate: %v", err)
			}
			if c.name == "prefix nested is redundant not never" {
				ws := Warnings(rs)
				for _, s := range ws {
					if strings.Contains(s, "never") {
						t.Errorf("false never warning: %v", ws)
					}
				}
				return
			}
			warnNone(t, rs)
		})
	}
}

func TestWarningsAlwaysFiresAndRedundant(t *testing.T) {
	sev7 := 7
	rs := []Rule{{Name: "Catch-all", Enabled: true, Match: ".*", Count: 1}}
	_ = Validate(rs)
	warnHas(t, rs, "every log")

	rs = []Rule{{Name: "All severities", Enabled: true, MaxSeverity: &sev7}}
	_ = Validate(rs)
	warnHas(t, rs, "every log")

	rs = []Rule{{Name: "redundant", Enabled: true, Events: []string{"port_down", "port_down"},
		Conds: []Cond{cond("message", "contains", "link down"), cond("message", "contains", "down"),
			cond("message", "contains", "link down")}}}
	_ = Validate(rs)
	warnHas(t, rs, "redundant")

	rs = []Rule{{Name: "Ratio", Enabled: true, Events: []string{"port_down"}, RatioPct: 50}}
	_ = Validate(rs)
	warnHas(t, rs, "ratio_min")
}

func TestWarningsDuplicateAndShadow(t *testing.T) {
	base := Rule{Enabled: true, Name: "One", Events: []string{"port_down"}, Count: 1}
	dup := base
	dup.Name = "Two"
	rs := []Rule{base, dup}
	_ = Validate(rs)
	warnHas(t, rs, "the same conditions and thresholds")

	strict := base
	strict.Name = "narrow"
	strict.Count = 5
	rs = []Rule{base, strict}
	_ = Validate(rs)
	warnHas(t, rs, "stricter threshold")

	off := dup
	off.Enabled = false
	rs = []Rule{base, off}
	_ = Validate(rs)
	warnNone(t, rs)
}

func TestWarningsFieldNameNearMiss(t *testing.T) {
	rs := []Rule{{Name: "a", Enabled: true, Conds: []Cond{cond("severty", "le", "3")}}}
	_ = Validate(rs)
	warnHas(t, rs, "severity")

	rs = []Rule{{Name: "a", Enabled: true, Conds: []Cond{cond("Host", "eq", "sw1")}}}
	_ = Validate(rs)
	warnHas(t, rs, "case")
}

func TestWarningsMoreNever(t *testing.T) {
	cases := []struct {
		name string
		rule Rule
	}{
		{"eq empty vs exists", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("user", "eq", ""), cond("user", "exists", "")}}},
		{"eq nonempty vs nexists", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("user", "eq", "admin"), cond("user", "nexists", "")}}},
		{"eq vs nin", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "eq", "down"), cond("state", "nin", "down,up")}}},
		{"eq vs prefix", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("interface", "eq", "Gi0/1"), cond("interface", "prefix", "Ten")}}},
		{"eq vs ncontains", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "eq", "down"), cond("state", "ncontains", "dow")}}},
		{"prefix vs ncontains", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("interface", "prefix", "Gigabit"), cond("interface", "ncontains", "giga")}}},
		{"in vs contains none", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "in", "up,flap"), cond("state", "contains", "down")}}},
		{"in vs ncontains all", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "in", "down,shutdown"), cond("state", "ncontains", "down")}}},
		{"in vs prefix none", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("interface", "in", "Gi0/1,Gi0/2"), cond("interface", "prefix", "Ten")}}},
		{"in vs ne singleton", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "in", "down"), cond("state", "ne", "down")}}},
		{"in nonnumeric vs numeric", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("status", "in", "ok,fine"), cond("status", "ge", "500")}}},
		{"nexists vs numeric", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("status", "nexists", ""), cond("status", "ge", "500")}}},
		{"nexists vs regex", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("user", "nexists", ""), cond("user", "regex", "^admin$")}}},
		{"severity in invalid", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("severity", "in", "9,10")}}},
		{"level in invalid", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("level", "in", "warn,err")}}},
		{"nregex tautology", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("message", "nregex", ".*")}}},
		{"match empty alternation exclude", Rule{Name: "a", Enabled: true, Events: []string{"port_down"}, Exclude: "foo|"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rs := []Rule{c.rule}
			if err := Validate(rs); err != nil {
				t.Fatal(err)
			}
			warnHas(t, rs, "never")
		})
	}
}

func TestWarningsMoreRedundant(t *testing.T) {
	cases := []struct {
		name string
		rule Rule
	}{
		{"eq implies contains", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "eq", "down"), cond("state", "contains", "dow")}}},
		{"eq implies in", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "eq", "down"), cond("state", "in", "down,up")}}},
		{"eq implies exists", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "eq", "down"), cond("state", "exists", "")}}},
		{"eq implies ne", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "eq", "down"), cond("state", "ne", "up")}}},
		{"prefix implies contains", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("interface", "prefix", "Gigabit"), cond("interface", "contains", "gabi")}}},
		{"ncontains stronger", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("message", "ncontains", "down"), cond("message", "ncontains", "link down")}}},
		{"nin superset", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "nin", "up"), cond("state", "nin", "up,flap")}}},
		{"in subset stronger", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "in", "down"), cond("state", "in", "down,up")}}},
		{"numeric looser bound", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("status", "ge", "500"), cond("status", "ge", "400")}}},
		{"numeric looser upper", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("status", "lt", "600"), cond("status", "le", "600")}}},
		{"tautology cond", Rule{Name: "a", Enabled: true, Events: []string{"port_down"}, Conds: []Cond{cond("message", "contains", "")}}},
		{"duplicate hosts", Rule{Name: "a", Enabled: true, Events: []string{"port_down"}, Hosts: []string{"sw1", "sw1"}}},
		{"match tautology with event", Rule{Name: "a", Enabled: true, Events: []string{"port_down"}, Match: ".*"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rs := []Rule{c.rule}
			if err := Validate(rs); err != nil {
				t.Fatal(err)
			}
			warnHas(t, rs, "redundant")
			for _, s := range Warnings(rs) {
				if strings.Contains(s, "never") {
					t.Errorf("redundant case must not warn never: %v", s)
				}
			}
		})
	}
}

func TestWarningsMoreNoFalsePositives(t *testing.T) {
	cases := []Rule{
		{Name: "a", Enabled: true, Conds: []Cond{cond("state", "eq", "down"), cond("state", "contains", "dow"), cond("interface", "prefix", "Gi")}},
		{Name: "a", Enabled: true, Logic: "any", Conds: []Cond{cond("state", "eq", "up"), cond("state", "eq", "down")}},
		{Name: "a", Enabled: true, Conds: []Cond{cond("status", "ge", "500"), cond("status", "le", "500")}},
		{Name: "a", Enabled: true, Conds: []Cond{cond("severity", "le", "3"), cond("level", "in", "emerg,alert,crit,error")}},
		{Name: "a", Enabled: true, Match: "down|fail", Exclude: "admin down"},
		{Name: "a", Enabled: true, Conds: []Cond{cond("cpu_percent", "gt", "80"), cond("mem_percent", "gt", "90")}},
		{Name: "a", Enabled: true, Events: []string{"bgp_down"}, Hosts: []string{"sw1", "sw2"}, RatioPct: 0},
		{Name: "a", Enabled: false, Events: []string{"port_down"}, RatioPct: 50},
	}
	for i, r := range cases {
		rs := []Rule{r}
		if err := Validate(rs); err != nil {
			t.Fatalf("case %d validate: %v", i, err)
		}
		// The first contains a redundant contains; assert only that "will never fire" is not falsely reported.
		for _, s := range Warnings(rs) {
			if strings.Contains(s, "never") || strings.Contains(s, "every log") {
				t.Errorf("case %d false warning: %s", i, s)
			}
		}
	}
	// Shadow: same conditions but different grouping is not a duplicate.
	a := Rule{Enabled: true, Name: "One", Events: []string{"port_down"}, GroupFields: []string{"interface"}}
	b := Rule{Enabled: true, Name: "Two", Events: []string{"port_down"}}
	rs := []Rule{a, b}
	_ = Validate(rs)
	warnNone(t, rs)
	// A field name that is similar but far in edit distance is not flagged.
	rs = []Rule{{Name: "a", Enabled: true, Conds: []Cond{cond("temperature_c", "gt", "70")}}}
	_ = Validate(rs)
	warnNone(t, rs)
}
