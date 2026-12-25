package syslog

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

// allRes collects every regex used by the event catalog (covered indirectly via package variables and a set of samples).
var probe = []string{
	"%link-3-updown: interface gigabitethernet1/0/1, changed state to down",
	"bgp neighbor 10.0.0.1 down hold timer expired", "ospf nbr state changed from full to down",
	"upstream timed out (110: connection timed out) while reading response header from upstream",
	"connect() failed (111: connection refused) while connecting to upstream", "no live upstreams",
	"fan 2 failed", "power supply 1 failure", "temperature too high", "failed password for root from 1.2.3.4",
	"", "x", "downdown", "\u7aef\u53e3 down", "\u94fe\u8def\u4e2d\u65ad", "ah01102", "the quick brown fox",
}

func TestPrefilterEquivalent(t *testing.T) {
	for _, src := range []*Re{reTarget, reBGP, reOSPF, reISIS, reNbrDownW, reNbrUpW, reLinkCtx, reNotPort, reAdminDown} {
		plain := regexp.MustCompile(src.String())
		for _, s := range probe {
			if src.MatchString(s) != plain.MatchString(s) {
				t.Errorf("prefilter changed the result: %q vs %q", src.String(), s)
			}
		}
	}
}

func TestRequired(t *testing.T) {
	cases := map[string][]string{
		`abc`:                  {"abc"},
		`foo|bar`:              {"foo", "bar"},
		`x(ab|cd)+y`:           {"ab", "cd"},
		`a?b`:                  {"b"},
		`fan.*fail`:            {"fan"}, // fail is a common word; the prefilter picks the rarer fan
		`(foo|.*)`:             nil,
		`\bdown\b`:             {"down"},
		`(?i)down`:             nil,
		`[0-9]+`:               nil,
		`interface (\S+)`:      {"interface "},
		`\bbfd\b.*(down|fail)`: {"bfd"}, // down/fail are common; picking bfd is what filters
	}
	for p, want := range cases {
		got := newRe(p).lits
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s: got %v, want %v", p, got, want)
		}
	}
}

func classifyBoth(line string) (on, off []string) {
	m := Parse(line, "10.0.0.1", time.Now())
	on = append([]string{}, m.Events...)
	prefilterOn = false
	m.classify()
	prefilterOn = true
	return on, m.Events
}

// FuzzPrefilter: for any log, event tags with the prefilter on and off must be identical (covering every catalog regex).
func FuzzPrefilter(f *testing.F) {
	for _, s := range probe {
		f.Add(s)
	}
	for _, s := range fixtureLines {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if on, off := classifyBoth(s); strings.Join(on, ",") != strings.Join(off, ",") {
			t.Fatalf("events differ %q: on %v off %v", s, on, off)
		}
	})
}

var fixtureLines = []string{
	"<187>Dec  4 10:00:00 sw %LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down",
	"<188>Dec  4 10:00:00 sw %%01IFNET/4/LINK_STATE(l)[1]:The line protocol IP on the interface GE0/0/1 has entered the DOWN state.",
	"<187>Dec  4 10:00:00 r1 %BGP-5-ADJCHANGE: neighbor 10.1.1.1 Down BGP Notification sent",
	"<187>Dec  4 10:00:00 r1 rpd[1]: BGP_NEIGHBOR_STATE_CHANGED: BGP peer 10.0.0.2 changed state from Established to Idle",
	"<134>Dec  4 10:00:00 lb haproxy[1]: Server be_app/app1 is DOWN, reason: Layer4 timeout",
	`<134>Dec  4 10:00:00 w nginx: 1.2.3.4 - - [04/Dec/2026:10:00:00 +0800] "GET / HTTP/1.1" 504 1 "-" "x"`,
	"<131>Dec  4 10:00:00 bmc ipmi: Fan 3 Lower Critical going low",
	"<38>Dec  4 10:00:00 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2",
	"<11>Dec  4 10:00:00 h kernel: Out of memory: Killed process 123 (java)",
}

func TestPrefilterOnOffSame(t *testing.T) {
	for _, l := range append(fixtureLines, probe...) {
		if on, off := classifyBoth(l); strings.Join(on, ",") != strings.Join(off, ",") {
			t.Errorf("%q: on %v off %v", l, on, off)
		}
	}
}

func TestNoBadPatterns(t *testing.T) {
	if len(badPatterns) > 0 {
		t.Fatalf("built-in regex failed to compile: %v", badPatterns)
	}
	if newRe("(").MatchString("(") || len(badPatterns) != 1 {
		t.Fatal("a bad regex must record an error and never match, not crash")
	}
	badPatterns = nil
}

func TestPrefilterCommonWordPenalty(t *testing.T) {
	// down/state are common words: the prefilter must pick a rare literal, or every log containing down runs the regex
	cases := map[string]string{
		`\bbfd\b.*(down|fail)`:                    "bfd",
		`(vrrp|hsrp).*(state|change)`:             "vrrp",
		`(ipsec|tunnel|vpn).*(down|fail|expired)`: "ipsec",
	}
	for p, first := range cases {
		lits := newRe(p).lits
		if len(lits) == 0 || lits[0] != first {
			t.Errorf("%s: lits=%v, want prefix %s", p, lits, first)
		}
	}
	// recognition matches prefilter-off (common-word downweighting only affects which group is picked, not correctness)
	for _, line := range []string{
		"<187>Dec  4 10:00:01 sw1 BFD session down",
		"<187>Dec  4 10:00:01 sw1 VRRP state change to master",
		"<187>Dec  4 10:00:01 sw1 Interface Gi1/0/1 changed state to down",
	} {
		on, off := classifyBoth(line)
		if strings.Join(on, ",") != strings.Join(off, ",") {
			t.Errorf("%q: prefilter on=%v off=%v", line, on, off)
		}
	}
}

func TestSubmatchIfGuard(t *testing.T) {
	if v := submatchIf(false, reCisco, "%LINK-3-UPDOWN: x"); v != nil {
		t.Errorf("false guard must not match: %v", v)
	}
	if v := submatchIf(true, reCisco, "%LINK-3-UPDOWN: x"); v == nil || v[1] != "LINK" {
		t.Errorf("true guard must match: %v", v)
	}
	// plain logs without % skip the vendor regexes; results unchanged
	m := Parse("<13>Dec  4 10:00:01 host sshd[1]: Accepted password for admin", "10.0.0.1", time.Now())
	if m.Vendor == "cisco" || m.Vendor == "huawei" || m.Vendor == "zte" {
		t.Errorf("vendor misjudged: %q", m.Vendor)
	}
}

// Patterns as users write them, also with characters whose upper and lower case are not a pair.
var userPatterns = []string{
	`(?i)%asa-1-(104001|104002|105005)`, `(?i)010c0053:|010c0018:|010c0083:`, `(?i)(fan|power supply).*(fail|fault)`, `(?i)action="tunnel-down"`,
	`(?i)SYSTEM,ha,.*,(state-change|ha2-link-change),.*(down|passive|non-functional)`, `backup completed`, `Down$`, `(?i)kernel panic|oops`,
	`(?i)task`, `(?i)\x{17f}ession`, `(?i)[ks]tack`, `(?i)ΣΊΣΥΦΟΣ`, `(?i)端口.*DOWN`, `端口`, `(?i:Link)-Down`, `x{2,}y`, `(?i)(a|b|)c?`, `(?i)straße`, `\x{FFFD}`, `(?i)İ|ı`, `[^a]bc`, `(?s)a.b`,
}

var userTexts = []string{
	"%ASA-1-104001: (Primary) Switching to ACTIVE", "Fan 1 FAILED", "power supply 2 Fault", "session opened", "ſeſſion opened", "SESSION", "tasK \u212a TAS\u212a", "\u212aERNEL PANIC",
	"σίσυφος Σίσυφος", "端口 GE1/0/1 Down", "端口 down", "link-DOWN Link-Down LINK-Down", "xxy XXY xy", "", "STRASSE straße STRAẞE", "bad \xff\xfe bytes", "\uFFFD", "İstanbul ı I i",
	"BACKUP COMPLETED", "backup completed", "system,HA,1,state-change,2,PASSIVE", "a\nb", "1bc abc",
}

func checkPattern(t *testing.T, p *Pattern, s string) {
	t.Helper()
	if got, want := p.MatchFolded(s, Fold(s)), p.MatchString(s); got != want {
		t.Errorf("the prefilter changed the result of %q (literals %q) for %q: %v, want %v", p.String(), p.lits, s, got, want)
	}
}

func TestPatternPrefilterEquivalent(t *testing.T) {
	filtered := 0
	for _, src := range userPatterns {
		p, err := NewPattern(src)
		if err != nil {
			t.Fatal(err)
		}
		if p.lits != nil {
			filtered++
		}
		for _, s := range append(append(append([]string{}, userTexts...), fixtureLines...), probe...) {
			checkPattern(t, p, s)
		}
	}
	if filtered < 14 {
		t.Errorf("only %d of %d patterns have a prefilter", filtered, len(userPatterns))
	}
	if _, err := NewPattern("("); err == nil {
		t.Error("a broken pattern was accepted")
	}
}

// FuzzPattern: whatever a user writes and a device sends, the prefilter must not change what matches.
func FuzzPattern(f *testing.F) {
	for i, p := range userPatterns {
		f.Add(p, userTexts[i%len(userTexts)])
	}
	f.Fuzz(func(t *testing.T, src, s string) {
		for _, v := range []string{src, "(?i)" + src} {
			if p, err := NewPattern(v); err == nil {
				checkPattern(t, p, s)
			}
		}
	})
}

func checkIface(t *testing.T, s string) {
	t.Helper()
	if reIface.MatchString(s) && !mayNameIface(s) {
		t.Errorf("the quick check misses the port name in %q", s)
	}
}

func TestIfacePrefilterMissesNoName(t *testing.T) {
	names := strings.Fields("HundredGigE HundredGigabitEthernet Forty-GigabitEthernet TwentyFiveGigE Twenty-Five-GigE TenGigabitEthernet TwoGigabitEthernet GigabitEthernet Gig GigE Gig-E " +
		"FortyGigE TenGigE XGigabitEthernet FastEthernet Ethernet Eth-Trunk Port-channel Bridge-Aggregation Route-Aggregation Vlan-interface Vlaninterface Vlanif AggregatePort Tunnel " +
		"Loopback Serial MEth 100GE 40GE 25GE 10GE XGE GE Te Gi Fa Fo Hu Twe Eth Et Po xgei gei ge xe et ae irb ethernet port trun\u212a loopbac\u212a \u017ferial")
	for _, n := range append(names, "Gig E", "Ten Gig E", "Twenty Five Gig Ethernet") {
		for _, sep := range []string{"", " ", "-", "_"} {
			for _, form := range []string{"%", "x %", "(%)", "8/%"} {
				for _, v := range []string{n, strings.ToLower(n), strings.ToUpper(n)} {
					checkIface(t, strings.ReplaceAll(form, "%", v+sep+"1/0/24"))
				}
			}
		}
	}
	for _, s := range []string{"", "1", "e1", "Accepted publickey for deploy from 203.0.113.9 seq1234", "10.1.2.3 -> 10.1.2.4"} {
		if mayNameIface(s) {
			t.Errorf("%q names no port, yet the full search would run", s)
		}
	}
	for _, s := range append(append([]string{}, fixtureLines...), probe...) {
		checkIface(t, s)
	}
}

func FuzzIfacePrefilter(f *testing.F) {
	for _, s := range fixtureLines {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { checkIface(t, s) })
}
