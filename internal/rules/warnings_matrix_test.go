package rules

import "testing"

// Matrix cases: one rule per row; want is the expected warning substring, empty means zero warnings.
func TestWarningsMatrix(t *testing.T) {
	cases := []struct {
		name string
		rule Rule
		want string
	}{
		// Unreachable
		{"eq-in-disjoint", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "eq", "flap"), cond("state", "in", "up,down")}}, "contradict each other"},
		{"contains-ncontains-super", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("message", "contains", "down"), cond("message", "ncontains", "link down")}}, ""},
		{"prefix-eq-mismatch", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("interface", "prefix", "Ten"), cond("interface", "eq", "Gi0/1")}}, "contradict each other"},
		{"in-nexists", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("user", "in", "admin,root"), cond("user", "nexists", "")}}, "contradict each other"},
		{"range-touch-strict", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("cpu", "gt", "80"), cond("cpu", "le", "80")}}, "empty numeric range"},
		{"range-touch-ok", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("cpu", "ge", "80"), cond("cpu", "le", "80")}}, ""},
		{"eq-percent-in-range", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("cpu", "eq", "90%"), cond("cpu", "gt", "80")}}, ""},
		{"eq-percent-out-range", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("cpu", "eq", "50%"), cond("cpu", "gt", "80")}}, "contradict each other"},
		{"severity-range-empty", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("severity", "le", "2"), cond("severity", "ge", "5")}}, "empty numeric range"},
		{"level-eq-ok", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("level", "eq", "error")}}, ""},
		{"match-exclude-regex-same", Rule{Name: "a", Enabled: true, Match: "down|fail", Exclude: "down|fail"}, "never"},
		{"match-exclude-regex-diff", Rule{Name: "a", Enabled: true, Match: "down|fail", Exclude: "admin"}, ""},
		// Redundant
		{"dup-cond", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "eq", "down"), cond("state", "eq", "down")}}, "redundant"},
		{"dup-group-field", Rule{Name: "a", Enabled: true, Events: []string{"port_down"}, GroupFields: []string{"interface", "interface"}}, "redundant"},
		{"contains-chain", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("message", "contains", "interface down"), cond("message", "contains", "down")}}, "redundant"},
		{"prefix-chain", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("interface", "prefix", "GigabitEthernet"), cond("interface", "prefix", "Giga")}}, "redundant"},
		{"bound-chain", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("status", "ge", "500"), cond("status", "gt", "400")}}, "redundant"},
		{"exists-implied-by-in", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("user", "in", "admin"), cond("user", "exists", "")}}, "redundant"},
		// Always fires
		{"always-cond", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("message", "prefix", "")}}, "every log"},
		{"always-nin-empty", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("state", "nin", ""), cond("message", "contains", "x")}}, "redundant"},
		{"not-always-event", Rule{Name: "a", Enabled: true, Events: []string{"reboot"}, Match: ".*"}, "redundant"},
		// Thresholds
		{"ratio-no-min", Rule{Name: "a", Enabled: true, Events: []string{"error_or_above"}, RatioPct: 10}, "ratio_min"},
		{"ratio-with-min", Rule{Name: "a", Enabled: true, Events: []string{"error_or_above"}, RatioPct: 10, RatioMin: 50}, ""},
		{"ratio-disabled", Rule{Name: "a", Enabled: false, Events: []string{"error_or_above"}, RatioPct: 10}, ""},
		// Field names
		{"field-hosts", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("hosts", "eq", "sw1")}}, "did you mean"},
		{"field-stat", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("stat", "eq", "down")}}, "did you mean"},
		{"field-interfac", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("interfac", "contains", "Gi")}}, "did you mean"},
		{"field-custom", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("fan_speed_rpm", "gt", "5000")}}, ""},
		{"field-known", Rule{Name: "a", Enabled: true, Conds: []Cond{cond("interface", "contains", "Gi")}}, ""},
		{"group-field-typo", Rule{Name: "a", Enabled: true, Events: []string{"port_down"}, GroupFields: []string{"interfac"}}, "did you mean"},
		// any logic
		{"any-one-impossible-ok", Rule{Name: "a", Enabled: true, Logic: "any", Conds: []Cond{cond("message", "ncontains", ""), cond("state", "eq", "down")}}, ""},
		{"any-dup", Rule{Name: "a", Enabled: true, Logic: "any", Conds: []Cond{cond("state", "eq", "down"), cond("state", "eq", "down")}}, "redundant"},
		{"any-eq-pair-ok", Rule{Name: "a", Enabled: true, Logic: "any", Conds: []Cond{cond("state", "eq", "up"), cond("state", "eq", "down")}}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rs := []Rule{c.rule}
			if err := Validate(rs); err != nil {
				t.Fatal(err)
			}
			if c.want == "" {
				warnNone(t, rs)
			} else {
				warnHas(t, rs, c.want)
			}
		})
	}
}

func TestWarningsShadowVariants(t *testing.T) {
	mk := func(name string, count int, window, cooldown Duration) Rule {
		return Rule{Enabled: true, Name: name, Events: []string{"port_down"},
			Count: count, Window: window, Cooldown: cooldown}
	}
	// The one with the longer window is looser
	rs := []Rule{mk("wide", 3, Duration(10*60*1e9), Duration(10*60*1e9)), mk("narrow", 3, Duration(5*60*1e9), Duration(10*60*1e9))}
	_ = Validate(rs)
	warnHas(t, rs, "stricter threshold")
	// Neither subsumes the other: one is stricter on count, the other on cooldown; do not report.
	rs = []Rule{mk("Alpha", 1, Duration(5*60*1e9), Duration(60*60*1e9)), mk("Beta", 5, Duration(5*60*1e9), Duration(60*1e9))}
	_ = Validate(rs)
	warnNone(t, rs)
	// Ratio rules do not participate in shadowing judgement
	a := mk("Alpha", 1, 0, 0)
	a.RatioPct, a.RatioMin = 50, 20
	b := mk("Beta", 1, 0, 0)
	rs = []Rule{a, b}
	_ = Validate(rs)
	warnNone(t, rs)
	// Different conditions: do not report
	c := mk("Gamma", 1, 0, 0)
	c.Events = []string{"bgp_down"}
	rs = []Rule{mk("Alpha", 1, 0, 0), c}
	_ = Validate(rs)
	warnNone(t, rs)
}

func TestWarningsFieldNameMatrix(t *testing.T) {
	typos := []struct{ field, want string }{
		{"hosts", "host"},
		{"soruce", "source"},
		{"vendo", "vendor"},
		{"modul", "module"},
		{"mnemonc", "mnemonic"},
		{"leve", "level"},
		{"severty", "severity"},
		{"messag", "message"},
		{"inpu", "input"},
		{"interfac", "interface"},
		{"port_des", "port_desc"},
		{"stat", "did you mean"},
		{"src_ipx", "src_ip"},
		{"users", "user"},
		{"statu", "did you mean"},
		{"metho", "method"},
		{"paths", "path"},
		{"client_ipx", "client_ip"},
		{"duration_m", "duration_ms"},
		{"upstrem", "upstream"},
		{"backen", "backend"},
		{"serve", "server"},
		{"neighbo", "neighbor"},
	}
	for _, c := range typos {
		rs := []Rule{{Name: "a", Enabled: true, Conds: []Cond{cond(c.field, "exists", "")}}}
		_ = Validate(rs)
		warnHas(t, rs, c.want)
	}
	known := []string{
		"host", "source", "vendor", "module", "mnemonic", "level", "severity",
		"message", "input", "interface", "port_desc", "state", "src_ip", "user",
		"status", "method", "path", "client_ip", "duration_ms", "upstream",
		"upstream_status", "backend", "server", "neighbor",
	}
	for _, f := range known {
		rs := []Rule{{Name: "a", Enabled: true, Events: []string{"port_down"},
			Conds: []Cond{cond(f, "contains", "x")}}}
		_ = Validate(rs)
		warnNone(t, rs)
	}
	custom := []string{
		"temperature_c", "fan_speed", "psu_state_text", "optical_rx_dbm",
		"bgp_peer_as", "ospf_area_id", "vlan_id_list", "mac_address",
		"serial_number", "firmware_version", "rack_position", "power_watts",
	}
	for _, f := range custom {
		rs := []Rule{{Name: "a", Enabled: true, Conds: []Cond{cond(f, "exists", "")}}}
		_ = Validate(rs)
		warnNone(t, rs)
	}
}

func TestWarningsDeterministicAndIdempotent(t *testing.T) {
	rs := []Rule{
		{Name: "contradict", Enabled: true, Conds: []Cond{
			cond("state", "contains", "down"),
			cond("state", "ncontains", "down"),
			cond("severty", "le", "3"),
		}},
		{Name: "Catch-all", Enabled: true, Match: ".*"},
		{Name: "Normal", Enabled: true, Events: []string{"port_down"}},
	}
	_ = Validate(rs)
	first := Warnings(rs)
	second := Warnings(rs)
	if len(first) == 0 {
		t.Fatal("expected warnings")
	}
	if len(first) != len(second) {
		t.Fatalf("warnings not deterministic: %v vs %v", first, second)
	}
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("warnings differ at %d: %q vs %q", i, first[i], second[i])
		}
	}
	seen := map[string]bool{}
	for _, s := range first {
		if seen[s] {
			t.Errorf("duplicate warning: %s", s)
		}
		seen[s] = true
	}
}
