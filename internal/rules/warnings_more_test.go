package rules

import "testing"

func TestTautologyRegex(t *testing.T) {
	yes := []string{
		".*",
		".*?",
		"(.*)",
		"[\\s\\S]*",
		"(?i).*",
		"(?s).*",
		"down|",
		"|down",
		"foo|bar|",
	}
	for _, p := range yes {
		if !tautologyRegex(p) {
			t.Errorf("tautologyRegex(%q) = false, want true", p)
		}
	}
	no := []string{
		"",
		"down",
		".+",
		"^.*$",
		"a*",
		"down|fail",
		"^down",
		"down$",
		"(down|)",
		"[a-z]*",
	}
	for _, p := range no {
		if tautologyRegex(p) {
			t.Errorf("tautologyRegex(%q) = true, want false", p)
		}
	}
}

func TestPlainLiteral(t *testing.T) {
	for _, p := range []string{"down", "link down", "Gi0/1", "Error"} {
		if !plainLiteral(p) {
			t.Errorf("plainLiteral(%q) = false", p)
		}
	}
	for _, p := range []string{"", "dow.", "a|b", "^down", "down$", "a+", "[ab]", `a\.b`} {
		if plainLiteral(p) {
			t.Errorf("plainLiteral(%q) = true", p)
		}
	}
}

func TestCondImpossibleTable(t *testing.T) {
	yes := []Cond{
		cond("message", "ncontains", ""),
		cond("state", "in", ""),
		cond("state", "in", ",,"),
		cond("message", "nregex", ".*"),
		cond("source", "nexists", ""),
		cond("level", "nexists", ""),
		cond("severity", "nexists", ""),
		cond("message", "nexists", ""),
		cond("severity", "eq", "8"),
		cond("severity", "eq", "-1"),
		cond("severity", "eq", "03"),
		cond("severity", "eq", "error"),
		cond("level", "eq", "warn"),
		cond("level", "eq", "3"),
		cond("severity", "in", "8,9"),
		cond("level", "in", "warn,err"),
		cond("severity", "gt", "7"),
		cond("severity", "ge", "8"),
		cond("severity", "lt", "0"),
		cond("severity", "le", "-1"),
	}
	for _, c := range yes {
		c := c
		if !condImpossible(&c) {
			t.Errorf("condImpossible(%+v) = false, want true", c)
		}
	}
	no := []Cond{
		cond("message", "ncontains", "down"),
		cond("state", "in", "down"),
		cond("message", "nregex", "down"),
		cond("user", "nexists", ""),
		cond("severity", "eq", "3"),
		cond("level", "eq", "error"),
		cond("severity", "in", "3,9"),
		cond("level", "in", "error,warn"),
		cond("severity", "gt", "6"),
		cond("severity", "ge", "7"),
		cond("severity", "lt", "1"),
		cond("severity", "le", "0"),
		cond("status", "gt", "9999"),
	}
	for _, c := range no {
		c := c
		if condImpossible(&c) {
			t.Errorf("condImpossible(%+v) = true, want false", c)
		}
	}
}

func TestCondTautologyTable(t *testing.T) {
	yes := []Cond{
		cond("message", "contains", ""),
		cond("message", "prefix", ""),
		cond("state", "nin", ""),
		cond("source", "exists", ""),
		cond("severity", "exists", ""),
		cond("message", "regex", ".*"),
		cond("severity", "ge", "0"),
		cond("severity", "gt", "-1"),
		cond("severity", "le", "7"),
		cond("severity", "lt", "8"),
		cond("level", "in", "emerg,alert,crit,error,warning,notice,info,debug"),
	}
	for _, c := range yes {
		c := c
		if !condTautology(&c) {
			t.Errorf("condTautology(%+v) = false, want true", c)
		}
	}
	no := []Cond{
		cond("message", "contains", "down"),
		cond("user", "exists", ""),
		cond("severity", "ge", "1"),
		cond("severity", "le", "6"),
		cond("level", "in", "error,warning"),
		cond("state", "ne", ""),
		cond("message", "regex", "down"),
	}
	for _, c := range no {
		c := c
		if condTautology(&c) {
			t.Errorf("condTautology(%+v) = true, want false", c)
		}
	}
}

func TestEditDistance(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"", "", 0},
		{"host", "host", 0},
		{"hosts", "host", 1},
		{"severty", "severity", 1},
		{"hst", "host", 1},
		{"state", "status", 2},
		{"user", "users", 1},
		{"interface", "interfaces", 1},
		{"abc", "xyz", 3},
		{"kitten", "sitting", 3},
	}
	for _, c := range cases {
		if got := editDistance(c.a, c.b); got != c.want {
			t.Errorf("editDistance(%q,%q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestRuleSignature(t *testing.T) {
	a := Rule{Name: "One", Events: []string{"port_down", "bgp_down"}, Hosts: []string{"sw2", "sw1"},
		Conds: []Cond{cond("state", "eq", "Down")}}
	b := Rule{Name: "Two", Events: []string{"bgp_down", "port_down"}, Hosts: []string{"sw1", "sw2"},
		Conds: []Cond{cond("state", "eq", "down")}}
	if ruleSignature(&a) != ruleSignature(&b) {
		t.Error("order/case differences must not change signature")
	}
	c := b
	c.Match = "down"
	if ruleSignature(&a) == ruleSignature(&c) {
		t.Error("different match must change signature")
	}
	d := b
	d.Conds = []Cond{cond("state", "eq", "up")}
	if ruleSignature(&a) == ruleSignature(&d) {
		t.Error("different cond must change signature")
	}
}

func TestWarningsAlwaysFireScoped(t *testing.T) {
	rs := []Rule{{Name: "a", Enabled: true, Hosts: []string{"sw1"}, Match: ".*"}}
	_ = Validate(rs)
	warnHas(t, rs, "every log of the selected devices")

	// Under any logic, one always-true condition + no other restriction = always fires.
	rs = []Rule{{Name: "a", Enabled: true, Logic: "any",
		Conds: []Cond{cond("message", "contains", ""), cond("state", "eq", "down")}}}
	_ = Validate(rs)
	warnHas(t, rs, "every log")

	// Under any logic, an always-true condition restricted by an event is not reported as always firing.
	rs = []Rule{{Name: "a", Enabled: true, Logic: "any", Events: []string{"port_down"},
		Conds: []Cond{cond("message", "contains", "")}}}
	_ = Validate(rs)
	for _, s := range Warnings(rs) {
		if len(s) > 0 && contains(s, "every log") {
			t.Errorf("false always-fire warning: %s", s)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
