package settings

import (
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

var at = time.Date(2026, 12, 4, 10, 0, 0, 0, time.Local)

func hitsFor(t *testing.T, rs []rules.Rule, line string) []string {
	t.Helper()
	h, err := rules.Test(rs, syslog.Parse(line, "10.0.0.1", at))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func names(rs []rules.Rule, enabled bool) []string {
	var out []string
	for _, r := range rs {
		if r.Enabled == enabled {
			out = append(out, r.Name)
		}
	}
	return out
}

func TestDefaultRulesAreWellFormed(t *testing.T) {
	rs := DefaultRules()
	seen := map[string]bool{}
	for _, r := range rs {
		if r.Name == "" || seen[r.Name] {
			t.Errorf("empty or duplicate name %q", r.Name)
		}
		seen[r.Name] = true
		for _, e := range r.Events {
			if !syslog.KnownEvent(e) {
				t.Errorf("%s: unknown event %s", r.Name, e)
			}
		}
		if r.Severity != "critical" && r.Severity != "warning" && r.Severity != "info" {
			t.Errorf("%s: severity %q", r.Name, r.Severity)
		}
	}
	// the product promise: a fresh install is quiet. Only the few that matter are on.
	if on := names(rs, true); len(on) != 29 {
		t.Errorf("%d rules enabled by default, want 29: %v", len(on), on)
	}
	if len(names(rs, false)) < 8 {
		t.Error("the disabled templates are part of the product: users switch them on")
	}
	// Validate fills defaults on a copy; the stored defaults stay as written
	cp := DefaultRules()
	if err := rules.Validate(cp); err != nil {
		t.Fatal(err)
	}
	// calling twice gives independent slices
	a, b := DefaultRules(), DefaultRules()
	a[0].Name = "changed"
	if b[0].Name == "changed" {
		t.Fatal("DefaultRules must return a fresh copy")
	}
}

func TestEnabledDefaultsFireOnTheirTargets(t *testing.T) {
	rs := DefaultRules()
	for _, c := range []struct{ rule, line string }{
		{"Device restart", "<186>Dec  4 10:00:00 sw1 %SYS-5-RESTART: System restarted"},
		{"Port down", "<189>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to down"},
		{"BGP neighbor down", "<189>Dec  4 10:00:00 r1 %BGP-5-ADJCHANGE: neighbor 192.0.2.1 Down BGP Notification received"},
		{"OSPF / IS-IS neighbor down", "<189>Dec  4 10:00:00 r1 %OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 on Gi0/0 from FULL to DOWN, Neighbor Down: Dead timer expired"},
		{"Loop / MAC flapping / broadcast storm", "<189>Dec  4 10:00:00 sw1 %SW_MATM-4-MACFLAP_NOTIF: Host 0000.1111.2222 in vlan 10 is flapping between port Gi0/1 and port Gi0/2"},
		{"Power / fan / temperature / UPS fault", "<189>Dec  4 10:00:00 sw1 %PLATFORM-1-PS_FAIL: Power supply 2 failed"},
		{"Emergency or alert severity log", "<1>Dec  4 10:00:00 sw1 something terrible"},
	} {
		found := false
		for _, h := range hitsFor(t, rs, c.line) {
			found = found || h == c.rule
		}
		if !found {
			t.Errorf("%q must fire on %q", c.rule, c.line)
		}
	}
}

func TestEnabledDefaultsStayQuietOnRoutineLines(t *testing.T) {
	// The default rule set is the first thing a customer sees. None of these everyday lines may trigger an enabled rule.
	enabled := map[string]bool{}
	for _, r := range DefaultRules() {
		if r.Enabled {
			enabled[r.Name] = true
		}
	}
	routine := []string{
		"<190>Dec  4 10:00:00 sw1 %SYS-6-LOGGINGHOST_STARTSTOP: Logging to host 10.0.0.9 port 514 started - CLI initiated",
		"<189>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to up",
		"<189>Dec  4 10:00:00 sw1 %BGP-5-ADJCHANGE: neighbor 192.0.2.1 Up",
		"<190>Dec  4 10:00:00 sw1 %SYS-5-CONFIG_I: Configured from console by admin on vty0 (10.0.0.5)",
		"<86>Dec  4 10:00:00 srv sshd[99]: Accepted publickey for deploy from 10.0.0.5 port 22 ssh2",
		"<190>Dec  4 10:00:00 sw1 %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] [Source: 10.0.0.5]",
		"<134>Dec  4 10:00:00 web1 nginx: 10.0.0.7 - - [04/Dec/2026:10:00:00 +0800] \"GET /index.html HTTP/1.1\" 200 612 \"-\" \"curl/8\"",
		"<190>Dec  4 10:00:00 sw1 %SYS-6-CLOCKUPDATE: System clock has been updated",
		"<190>Dec  4 10:00:00 sw1 %CDP-6-NEIGHBOR: new neighbor on Gi0/3",
		"<190>Dec  4 10:00:00 sw1 user typed show running-config",
		"<190>Dec  4 10:00:00 fw1 session 12345 allowed tcp 10.0.0.5:5555 -> 203.0.113.9:443",
		"<190>Dec  4 10:00:00 app1 {\"level\":\"info\",\"message\":\"request completed\",\"ms\":12}",
		"<189>Dec  4 10:00:00 sw1 %ENVMON-6-FAN_OK: Fan 2 is now OK",
		"<190>Dec  4 10:00:00 sw1 temperature normal: 38C",
		"<190>Dec  4 10:00:00 sw1 cpu utilization is 5%",
		"<190>Dec  4 10:00:00 sw1 snmp trap sent to 10.0.0.9",
	}
	for _, line := range routine {
		for _, h := range hitsFor(t, DefaultRules(), line) {
			if enabled[h] {
				t.Errorf("enabled default rule %q fires on a routine line: %q", h, line)
			}
		}
	}
}

func TestDisabledTemplatesWorkWhenSwitchedOn(t *testing.T) {
	rs := DefaultRules()
	for i := range rs {
		rs[i].Enabled = true
	}
	cases := []struct{ rule, line string }{
		{"Optical module fault", "<189>Dec  4 10:00:00 sw1 %SFF8472-5-THRESHOLD_VIOLATION: Te1/0/1: Rx power low alarm"},
		{"Port error-disabled (err-disable)", "<189>Dec  4 10:00:00 sw1 %PM-4-ERR_DISABLE: bpduguard error detected on Gi0/3, putting Gi0/3 in err-disable state"},
		{"Active/standby switchover", "<189>Dec  4 10:00:00 fw1 VRRP state changed from Backup to Master"},
		{"IP address conflict", "<189>Dec  4 10:00:00 sw1 %IP-4-DUPADDR: Duplicate address 10.1.1.1 on Vlan10"},
		{"Forwarding table full (ARP / MAC / route / TCAM)", "<189>Dec  4 10:00:00 sw1 TCAM resource table full"},
		{"High CPU or memory usage", "<189>Dec  4 10:00:00 sw1 %SYS-1-CPUHOG: CPU utilization is high: 98%"},
		{"Configuration changed", "<189>Dec  4 10:00:00 sw1 %SYS-5-CONFIG_I: Configured from console by admin"},
		{"BFD / LDP / VPN tunnel down", "<189>Dec  4 10:00:00 fw1 IPSec tunnel to 203.0.113.9 is down"},
		{"Successful device login", "<86>Dec  4 10:00:00 srv sshd[99]: Accepted password for root from 1.2.3.4 port 22 ssh2"},
	}
	for _, c := range cases {
		found := false
		for _, h := range hitsFor(t, rs, c.line) {
			found = found || h == c.rule
		}
		if !found {
			t.Errorf("template %q must fire on %q", c.rule, c.line)
		}
	}
}

func TestFlapRuleCountsPerInterface(t *testing.T) {
	var flap rules.Rule
	for _, r := range DefaultRules() {
		if strings.HasPrefix(r.Name, "Port flapping") {
			flap = r
			flap.Enabled = true
		}
	}
	e := rules.NewEngine()
	if err := e.Load([]rules.Rule{flap}); err != nil {
		t.Fatal(err)
	}
	line := func(ifc, state string, sec int) syslog.Message {
		return syslog.Parse("<189>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface "+ifc+", changed state to "+state, "10.0.0.1", at.Add(time.Duration(sec)*time.Second))
	}
	// four transitions on Gi0/1 alert, even though other ports are also noisy
	var alerts int
	for i, st := range []string{"down", "up", "down", "up"} {
		alerts += len(e.Process(line("GigabitEthernet0/1", st, i*30)))
		alerts += len(e.Process(line("GigabitEthernet0/2", "down", i*30+1))) // one event each is not a flap of Gi0/2 until 4
	}
	if alerts != 2 { // Gi0/1 after its 4th, Gi0/2 after its 4th
		t.Fatalf("alerts %d, want 2 (one per flapping interface)", alerts)
	}
	// three transitions are not enough
	e2 := rules.NewEngine()
	e2.Load([]rules.Rule{flap})
	n := 0
	for i, st := range []string{"down", "up", "down"} {
		n += len(e2.Process(line("GigabitEthernet0/3", st, i*30)))
	}
	if n != 0 {
		t.Fatal("3 transitions must not alert")
	}
}

// Built-in default rules must produce zero logic warnings, or users get warned the moment they save and warnings lose credibility.
func TestDefaultRulesNoLogicWarnings(t *testing.T) {
	rs := DefaultRules()
	if err := rules.Validate(rs); err != nil {
		t.Fatal(err)
	}
	if ws := rules.Warnings(rs); len(ws) != 0 {
		t.Errorf("default rules must have zero warnings, got %v", ws)
	}
}

// v2.0.0: login attacks are no longer a hidden correlation knob, but two visible built-in rule templates, off by default.
func TestLoginAttackTemplatesAreVisibleRules(t *testing.T) {
	byName := map[string]bool{}
	for _, r := range DefaultRules() {
		if strings.HasPrefix(r.Name, "Login brute force (5 or more failures from one source in 5 minutes)") || strings.HasPrefix(r.Name, "Login failure flood (20 or more failures from one source in 5 minutes)") {
			byName[r.Name] = true
			if r.Enabled || len(r.Events) != 1 || r.Events[0] != "login_fail" || len(r.GroupFields) != 1 || r.GroupFields[0] != "src_ip" {
				t.Fatalf("login template shape: %+v", r)
			}
		}
	}
	if len(byName) != 2 {
		t.Fatalf("want two login-attack templates, got %v", byName)
	}
	if err := rules.Validate(DefaultRules()); err != nil {
		t.Fatal(err)
	}
}

// Once enabled, the login-attack templates really count by source IP: 5 failures from one IP fire,
// failures spread across IPs do not add up; 20 fires the more severe one.
func TestLoginAttackTemplatesFirePerSourceIP(t *testing.T) {
	var brute, spray rules.Rule
	for _, r := range DefaultRules() {
		if strings.HasPrefix(r.Name, "Login brute force (5 or more failures from one source in 5 minutes)") {
			brute = r
			brute.Enabled = true
		}
		if strings.HasPrefix(r.Name, "Login failure flood (20 or more failures from one source in 5 minutes)") {
			spray = r
			spray.Enabled = true
		}
	}
	fail := func(ip string, sec int) syslog.Message {
		return syslog.Parse("<38>Dec  4 10:00:00 srv sshd[99]: Failed password for root from "+ip+" port 22 ssh2",
			"10.0.0.9", at.Add(time.Duration(sec)*time.Second))
	}
	e := rules.NewEngine()
	if err := e.Load([]rules.Rule{brute, spray}); err != nil {
		t.Fatal(err)
	}
	// four failures from one IP: below the threshold
	for i := 0; i < 4; i++ {
		if got := e.Process(fail("203.0.113.5", i)); len(got) != 0 {
			t.Fatalf("failure %d must not alert yet: %+v", i+1, got)
		}
	}
	// failures from other IPs do not add to that IP's count
	for i, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"} {
		if got := e.Process(fail(ip, 10+i)); len(got) != 0 {
			t.Fatalf("scattered failures must not alert: %+v", got)
		}
	}
	// the fifth from the same IP fires exactly the brute-force rule
	got := e.Process(fail("203.0.113.5", 20))
	if len(got) != 1 || !strings.HasPrefix(got[0].Rule, "Login brute force (5 or more failures from one source in 5 minutes)") {
		t.Fatalf("fifth failure from one IP: %+v", got)
	}
	// a fresh engine: twenty failures fire the critical template too
	e2 := rules.NewEngine()
	if err := e2.Load([]rules.Rule{brute, spray}); err != nil {
		t.Fatal(err)
	}
	var names []string
	for i := 0; i < 20; i++ {
		for _, a := range e2.Process(fail("203.0.113.9", i)) {
			names = append(names, a.Rule)
		}
	}
	joined := strings.Join(names, ",")
	if !strings.Contains(joined, "Login brute force (5 or more failures from one source in 5 minutes)") || !strings.Contains(joined, "Login failure flood (20 or more failures from one source in 5 minutes)") {
		t.Fatalf("twenty failures must fire both templates, got %v", names)
	}
}

func TestDefaultEnabledRulesHaveNoCooldown(t *testing.T) {
	for _, r := range DefaultRules() {
		if r.Enabled && r.Cooldown != 0 {
			t.Errorf("default-enabled rule %q has cooldown %v, want 0 (no silence)", r.Name, time.Duration(r.Cooldown))
		}
	}
}

// Every default-on vendor fault fires on its verified sample, stays quiet on a
// routine line, and carries no cooldown.
func TestDefaultVendorRulesFireAndStayQuiet(t *testing.T) {
	samples := map[string]string{}
	for _, tp := range Templates() {
		samples[tp.Rule.Name] = tp.Sample
	}
	rs := DefaultVendorRules()
	if len(rs) != 22 {
		t.Fatalf("got %d default vendor rules, want 22", len(rs))
	}
	for _, r := range rs {
		if !r.Enabled || r.Cooldown != 0 {
			t.Errorf("%s: enabled=%v cooldown=%v, want enabled with no cooldown", r.Name, r.Enabled, r.Cooldown)
		}
		if fireCount(t, r, samples[r.Name], "10.0.0.1") == 0 {
			t.Errorf("%s: sample did not fire: %s", r.Name, samples[r.Name])
		}
		benign := "<190>Dec 10 10:00:00 sw1: routine status ok, all links normal"
		if fireCount(t, r, benign, "10.0.0.1") != 0 {
			t.Errorf("%s: routine line falsely fired", r.Name)
		}
	}
}
