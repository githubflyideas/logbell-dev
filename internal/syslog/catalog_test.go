package syslog

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

var parseNow = time.Date(2026, 12, 4, 10, 0, 0, 0, time.Local)

func events(line string) []string { m := Parse(line, "10.0.0.1", parseNow); return m.Events }

func hasEv(evs []string, id string) bool {
	for _, e := range evs {
		if e == id {
			return true
		}
	}
	return false
}

// Each case is one real-looking device line and the event it must (or must not) raise.
func TestCatalogPositive(t *testing.T) {
	cases := []struct{ event, line string }{
		{"port_down", "<189>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to down"},
		{"port_down", "<189>Dec  4 10:00:00 sw1 %LINEPROTO-5-UPDOWN: Line protocol on Interface Vlan10, changed state to down"},
		{"port_down", "<188>Dec  4 10:00:00 HW %%01IFNET/4/LINK_STATE(l)[1]:The line protocol on the interface GigabitEthernet0/0/3 has entered the DOWN state."},
		{"port_down", "<28>Dec  4 10:00:00 mx mib2d[1]: SNMP_TRAP_LINK_DOWN: ifIndex 5, ifOperStatus down(2), ifName ge-0/0/1"},
		{"port_up", "<189>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to up"},
		{"port_up", "<188>Dec  4 10:00:00 HW %%01IFNET/4/LINK_STATE(l)[1]:The line protocol on the interface GigabitEthernet0/0/3 has entered the UP state."},
		{"port_admin_down", "<189>Dec  4 10:00:00 sw1 %LINK-5-CHANGED: Interface GigabitEthernet0/2, changed state to administratively down"},
		{"port_errdisable", "<189>Dec  4 10:00:00 sw1 %PM-4-ERR_DISABLE: bpduguard error detected on Gi0/3, putting Gi0/3 in err-disable state"},
		{"port_errdisable", "<189>Dec  4 10:00:00 sw1 %PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred on port Gi0/4"},
		{"port_speed_change", "<189>Dec  4 10:00:00 sw1 %CDP-4-DUPLEX_MISMATCH: duplex mismatch discovered on GigabitEthernet0/1"},
		{"optic_alarm", "<189>Dec  4 10:00:00 sw1 %SFF8472-5-THRESHOLD_VIOLATION: Te1/0/1: Rx power low alarm; Operating value: -22.1 dBm"},
		{"optic_alarm", "<189>Dec  4 10:00:00 sw1 transceiver removed from Te1/0/2"},
		{"stp_change", "<189>Dec  4 10:00:00 sw1 %SPANTREE-5-TOPOTRAP: Topology Change Trap for vlan 10"},
		{"stp_change", "<189>Dec  4 10:00:00 sw1 MSTP topology change detected on instance 0"},
		{"loop", "<189>Dec  4 10:00:00 sw1 %SW_MATM-4-MACFLAP_NOTIF: Host 0000.1111.2222 in vlan 10 is flapping between port Gi0/1 and port Gi0/2"},
		{"loop", "<189>Dec  4 10:00:00 sw1 loop detected on port Gi0/5"},
		{"loop", "<189>Dec  4 10:00:00 sw1 broadcast storm control on Gi0/6"},
		{"ha_switch", "<189>Dec  4 10:00:00 fw1 VRRP state changed from Backup to Master on vlan 100"},
		{"ha_switch", "<189>Dec  4 10:00:00 fw1 HA failover: unit switched to active"},
		{"arp_conflict", "<189>Dec  4 10:00:00 sw1 %IP-4-DUPADDR: Duplicate address 10.1.1.1 on Vlan10, sourced by 0000.1111.2222"},
		{"table_full", "<189>Dec  4 10:00:00 sw1 TCAM resource table full, cannot install route"},
		{"table_full", "<189>Dec  4 10:00:00 sw1 MAC address table is full on vlan 10"},
		{"poe_fault", "<189>Dec  4 10:00:00 sw1 %ILPOWER-3-CONTROLLER_PORT_ERR: Controller port error, Interface Gi0/7: Power Controller reports power Imax error detected"},
		{"poe_fault", "<189>Dec  4 10:00:00 sw1 PoE overload on Gi0/8"},
		{"bgp_down", "<189>Dec  4 10:00:00 r1 %BGP-5-ADJCHANGE: neighbor 192.0.2.1 Down BGP Notification received"},
		{"bgp_down", "<189>Dec  4 10:00:00 r1 BGP: 192.0.2.1 Hold Timer expired, session down"},
		{"bgp_up", "<189>Dec  4 10:00:00 r1 %BGP-5-ADJCHANGE: neighbor 192.0.2.1 Up"},
		{"ospf_down", "<189>Dec  4 10:00:00 r1 %OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 on Gi0/0 from FULL to DOWN, Neighbor Down: Dead timer expired"},
		{"ospf_up", "<189>Dec  4 10:00:00 r1 %OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 on Gi0/0 from LOADING to FULL, Loading Done"},
		{"isis_down", "<189>Dec  4 10:00:00 r1 %CLNS-5-ADJCHANGE: ISIS: Adjacency to r2 (Gi0/0) Down, hold time expired"},
		{"bfd_down", "<189>Dec  4 10:00:00 r1 %BFD-5-SESSION_STATE_DOWN: BFD session to neighbor 10.0.0.2 on interface Gi0/0 has gone down"},
		{"ldp_down", "<189>Dec  4 10:00:00 r1 %LDP-5-NBRCHG: LDP Neighbor 10.0.0.2:0 (1) is DOWN (Session closed by peer)"},
		{"vpn_down", "<189>Dec  4 10:00:00 fw1 IPSec tunnel to 203.0.113.9 is down"},
		{"reboot", "<189>Dec  4 10:00:00 sw1 %SYS-5-RESTART: System restarted --"},
		{"reboot", "<189>Dec  4 10:00:00 sw1 system is rebooting, reload requested by admin"},
		{"cpu_high", "<189>Dec  4 10:00:00 sw1 %SYS-1-CPUHOG: CPU utilization is high: 98%"},
		{"mem_high", "<189>Dec  4 10:00:00 sw1 %SYS-2-MALLOCFAIL: Memory allocation of 65536 bytes failed"},
		{"temp_high", "<189>Dec  4 10:00:00 sw1 %ENVMON-2-TEMP_CRITICAL: temperature high on sensor 1"},
		{"fan_fail", "<189>Dec  4 10:00:00 sw1 %PLATFORM-1-FAN_FAIL: Fan 2 failed"},
		{"power_fail", "<189>Dec  4 10:00:00 sw1 %PLATFORM-1-PS_FAIL: Power supply 2 failed"},
		{"ups_battery", "<189>Dec  4 10:00:00 ups1 UPS on battery power, runtime 12 min"},
		{"login_fail", "<189>Dec  4 10:00:00 sw1 %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 1.2.3.4]"},
		{"login_fail", "<86>Dec  4 10:00:00 srv sshd[99]: Failed password for invalid user bob from 1.2.3.4 port 22 ssh2"},
		{"login_ok", "<86>Dec  4 10:00:00 srv sshd[99]: Accepted password for root from 1.2.3.4 port 22 ssh2"},
		{"login_ok", "<189>Dec  4 10:00:00 sw1 %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] [Source: 1.2.3.4]"},
		{"config_change", "<189>Dec  4 10:00:00 sw1 %SYS-5-CONFIG_I: Configured from console by admin on vty0 (1.2.3.4)"},
		{"emergency", "<0>Dec  4 10:00:00 sw1 kernel panic"},
		{"emergency", "<9>Dec  4 10:00:00 sw1 alert level message"},
		{"crit_or_above", "<10>Dec  4 10:00:00 sw1 critical message"},
		{"error_or_above", "<11>Dec  4 10:00:00 sw1 error message"},
	}
	for _, c := range cases {
		if evs := events(c.line); !hasEv(evs, c.event) {
			t.Errorf("%s not raised for %q (got %v)", c.event, c.line, evs)
		}
	}
}

// Lines that look similar but must NOT raise the event: the false positives we have been bitten by.
func TestCatalogNegative(t *testing.T) {
	cases := []struct{ event, line string }{
		{"port_down", "<189>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to up"},
		{"port_down", "<189>Dec  4 10:00:00 sw1 Interface Gi0/1 administratively down"},
		{"port_down", "<189>Dec  4 10:00:00 sw1 %BGP-5-ADJCHANGE: neighbor 192.0.2.1 Down"},
		{"port_down", "<189>Dec  4 10:00:00 lb1 pool member 10.0.0.5:80 is down"},
		{"port_down", "<189>Dec  4 10:00:00 srv disk sda is down for maintenance"},
		{"port_up", "<189>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to down"},
		{"bgp_down", "<189>Dec  4 10:00:00 r1 %BGP-5-ADJCHANGE: neighbor 192.0.2.1 Up"},
		{"bgp_down", "<189>Dec  4 10:00:00 r1 %OSPF-5-ADJCHG: Nbr 10.0.0.2 from FULL to DOWN"},
		{"bgp_up", "<189>Dec  4 10:00:00 r1 %BGP-5-ADJCHANGE: neighbor 192.0.2.1 Down"},
		{"ospf_down", "<189>Dec  4 10:00:00 r1 %OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 on Gi0/0 from LOADING to FULL"},
		{"bfd_down", "<189>Dec  4 10:00:00 r1 BFD session up to 10.0.0.2"},
		{"vpn_down", "<189>Dec  4 10:00:00 fw1 IPSec tunnel to 203.0.113.9 is up"},
		{"reboot", "<189>Dec  4 10:00:00 sw1 restart the web page"},
		{"login_fail", "<189>Dec  4 10:00:00 sw1 login success for admin"},
		{"login_ok", "<189>Dec  4 10:00:00 sw1 login failed for admin"},
		{"cpu_high", "<189>Dec  4 10:00:00 sw1 cpu utilization is 5%"},
		{"emergency", "<189>Dec  4 10:00:00 sw1 notice message"},
		{"crit_or_above", "<11>Dec  4 10:00:00 sw1 error message"},
		{"error_or_above", "<12>Dec  4 10:00:00 sw1 warning message"},
		{"temp_high", "<189>Dec  4 10:00:00 sw1 temperature normal"},
		{"fan_fail", "<189>Dec  4 10:00:00 sw1 fan speed normal"},
	}
	for _, c := range cases {
		if evs := events(c.line); hasEv(evs, c.event) {
			t.Errorf("%s wrongly raised for %q (got %v)", c.event, c.line, evs)
		}
	}
}

func TestCatalogIntegrity(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range Catalog {
		if e.ID == "" || e.Name == "" || e.Group == "" || e.match == nil {
			t.Errorf("incomplete catalog entry: %+v", e)
		}
		if seen[e.ID] {
			t.Errorf("duplicate id %s", e.ID)
		}
		seen[e.ID] = true
		if !KnownEvent(e.ID) || EventName(e.ID) != e.Name {
			t.Errorf("lookup of %s", e.ID)
		}
	}
	if KnownEvent("nope") || KnownEvent("") || EventName("nope") != "nope" {
		t.Error("unknown ids")
	}
	m := Message{Events: []string{"port_down", "nope"}}
	if got := m.EventNames(); got != "Port down, nope" {
		t.Errorf("EventNames=%q", got)
	}
	if (&Message{}).EventNames() != "" || (&Message{}).HasEvent("x") {
		t.Error("empty message")
	}
	if !m.HasEvent("port_down") || m.HasEvent("port_up") {
		t.Error("HasEvent")
	}
}

func TestSeverityEventsAreCumulative(t *testing.T) {
	for sev, want := range map[int][3]bool{0: {true, true, true}, 1: {true, true, true}, 2: {false, true, true}, 3: {false, false, true}, 4: {false, false, false}, 7: {false, false, false}} {
		m := Parse(fmt.Sprintf("<%d>Dec  4 10:00:00 sw1 plain words", sev), "1.1.1.1", parseNow)
		got := [3]bool{m.HasEvent("emergency"), m.HasEvent("crit_or_above"), m.HasEvent("error_or_above")}
		if got != want {
			t.Errorf("severity %d: %v want %v", sev, got, want)
		}
	}
}

func TestReclassifyAfterEdit(t *testing.T) {
	m := Parse("<189>Dec  4 10:00:00 sw1 hello", "1.1.1.1", parseNow)
	if len(m.Events) != 0 {
		t.Fatal(m.Events)
	}
	m.Message = "Interface Gi0/1 changed state to down"
	m.Fields = map[string]string{"interface": "Gi0/1", "state": "down"}
	m.Reclassify()
	if !m.HasEvent("port_down") {
		t.Fatalf("not reclassified: %v", m.Events)
	}
}

func TestParse3164Time(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.Local)
	cases := []struct {
		in   string
		want time.Time
	}{
		{"Dec  4 09:59:59", time.Date(2026, 12, 4, 9, 59, 59, 0, time.Local)},
		{"Dec 4 09:59:59", time.Date(2026, 12, 4, 9, 59, 59, 0, time.Local)},
		{"Dec  4 2026 09:59:59", time.Date(2026, 12, 4, 9, 59, 59, 0, time.Local)},
		{"Dec  4 09:59:59 2026", time.Date(2026, 12, 4, 9, 59, 59, 0, time.Local)},
		{"Dec  4 09:59:59.123", time.Date(2026, 12, 4, 9, 59, 59, 0, time.Local)},
		{"Jan  1 00:00:01", time.Date(2026, 1, 1, 0, 0, 1, 0, time.Local)},
		{"not a time", now},
		{"", now},
	}
	for _, c := range cases {
		if got := parse3164Time(c.in, now); !got.Equal(c.want) {
			t.Errorf("%q => %v want %v", c.in, got, c.want)
		}
	}
	// a December line seen in early January belongs to last year, not 11 months from now
	jan := time.Date(2027, 1, 2, 0, 5, 0, 0, time.Local)
	if got := parse3164Time("Dec 31 23:59:59", jan); got.Year() != 2026 {
		t.Errorf("year rollover: %v", got)
	}
	// a clock running a few hours ahead is kept in the current year
	if got := parse3164Time("Dec  4 12:00:00", now); got.Year() != 2026 {
		t.Errorf("slightly future: %v", got)
	}
}

func TestFixTZ(t *testing.T) {
	for in, want := range map[string]string{"2026-12-04T10:00:00+0800": "2026-12-04T10:00:00+08:00", "2026-12-04T10:00:00-0530": "2026-12-04T10:00:00-05:30",
		"2026-12-04T10:00:00+08:00": "2026-12-04T10:00:00+08:00", "2026-12-04T10:00:00Z": "2026-12-04T10:00:00Z", "x": "x", "": ""} {
		if got := fixTZ(in); got != want {
			t.Errorf("fixTZ(%q)=%q want %q", in, got, want)
		}
	}
}

func TestParseTimeFormats(t *testing.T) {
	cases := []struct {
		name, line string
		want       time.Time
	}{
		{"rfc5424", "<14>1 2026-12-04T10:00:00Z h app 1 - - hi", time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)},
		{"rfc5424 offset", "<14>1 2026-12-04T10:00:00+08:00 h app 1 - - hi", time.Date(2026, 12, 4, 2, 0, 0, 0, time.UTC)},
		{"rfc3164", "<14>Dec  4 09:00:00 h app: hi", time.Date(2026, 12, 4, 9, 0, 0, 0, time.Local)},
	}
	for _, c := range cases {
		m := Parse(c.line, "1.1.1.1", parseNow)
		if !m.Time.Equal(c.want) {
			t.Errorf("%s: %v want %v", c.name, m.Time, c.want)
		}
		if m.Received != parseNow {
			t.Errorf("%s: Received must be the time we got it", c.name)
		}
	}
	if m := Parse("<14>1 - h app 1 - - hi", "1.1.1.1", parseNow); m.Host != "h" {
		t.Errorf("nil timestamp: %+v", m)
	}
}

func TestParseNeverPanicsOnOddInput(t *testing.T) {
	odd := []string{"", "<", "<>", "<999>", "<14", "<14>", "<14>1", "<14>1 ", "<14>1 - - - - - -", "\x00\x01\x02", strings.Repeat("<14>", 500),
		"<14>Dec", "<14>Dec  4", "<14>Dec  4 10:00:00", "<14>Dec  4 10:00:00 ", "<14>Dec  4 10:00:00 h", "<14>Dec  4 10:00:00 h :", "{", "{}", `{"a":`,
		strings.Repeat("a", 100000), "\u65e5\u5fd7��", "<14>1 2026-13-45T99:99:99Z h a 1 - - x", "%%", "%%01", "%%01A/4/B", "%", "date= time= devname=",
		`devname="`, `type="event" subtype=`, "<14>Dec  4 10:00:00 h [", "<14>Dec  4 10:00:00 h [a b=\"", "<14>1 2026-12-04T10:00:00Z h a 1 - [x y=\"1\"", `<14>Dec  4 10:00:00 h "GET`}
	for _, l := range odd {
		m := Parse(l, "1.1.1.1", parseNow)
		if m.Severity < 0 || m.Severity > 7 {
			t.Errorf("%q: severity %d", l, m.Severity)
		}
		if m.Received != parseNow || m.Source != "1.1.1.1" {
			t.Errorf("%q: source/received lost", l)
		}
		if m.Raw != l {
			t.Errorf("%q: raw changed", l)
		}
	}
}

func TestPriority(t *testing.T) {
	for pri, want := range map[int]struct {
		sev int
		lvl string
	}{0: {0, "emerg"}, 7: {7, "debug"}, 8: {0, "emerg"}, 14: {6, "info"}, 189: {5, "notice"}, 191: {7, "debug"}, 165: {5, "notice"}, 27: {3, "error"}} {
		m := Parse(fmt.Sprintf("<%d>Dec  4 10:00:00 h x", pri), "1.1.1.1", parseNow)
		if m.Severity != want.sev || m.Level != want.lvl {
			t.Errorf("<%d>: %d %s want %d %s", pri, m.Severity, m.Level, want.sev, want.lvl)
		}
	}
	if m := Parse("no priority at all", "1.1.1.1", parseNow); m.Severity != 6 {
		t.Errorf("default severity %d, want 6 (info)", m.Severity)
	}
}

func TestRecognizedAndUnrecognizedTracker(t *testing.T) {
	known := Parse("<189>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface Gi0/1, changed state to down", "1.1.1.1", parseNow)
	junk := Parse("blah blah", "2.2.2.2", parseNow)
	if !known.Recognized() || junk.Recognized() {
		t.Fatalf("known=%v junk=%v", known.Recognized(), junk.Recognized())
	}
	u := NewUnrecognized()
	for i := 0; i < 8; i++ {
		m := junk
		m.Raw = fmt.Sprintf("line %d", i)
		m.Received = parseNow.Add(time.Duration(i) * time.Second)
		m.Host = "box"
		u.Add(m)
	}
	other := junk
	other.Source = "3.3.3.3"
	other.Raw = strings.Repeat("x", 5000)
	u.Add(other)
	l := u.List()
	if len(l) != 2 || l[0].Source != "2.2.2.2" || l[0].Count != 8 || l[0].Host != "box" {
		t.Fatalf("list: %+v", l)
	}
	if len(l[0].Sample) != unknownSamples || l[0].Sample[0] != "line 3" || l[0].Sample[4] != "line 7" {
		t.Fatalf("only the latest samples are kept: %v", l[0].Sample)
	}
	if len(l[1].Sample[0]) != unknownLineMax {
		t.Fatalf("sample length %d", len(l[1].Sample[0]))
	}
	if !l[0].First.Equal(parseNow) || !l[0].Last.Equal(parseNow.Add(7*time.Second)) {
		t.Fatalf("times: %v %v", l[0].First, l[0].Last)
	}
	// List returns copies
	l[0].Sample[0] = "tampered"
	if u.List()[0].Sample[0] == "tampered" {
		t.Fatal("List leaked internal slice")
	}
	u.Reset()
	if len(u.List()) != 0 {
		t.Fatal("Reset")
	}
}

func TestUnrecognizedIsBounded(t *testing.T) {
	u := NewUnrecognized()
	for i := 0; i < unknownSources+50; i++ {
		u.Add(Message{Source: fmt.Sprintf("10.0.%d.%d", i/250, i%250), Raw: "x", Received: parseNow.Add(time.Duration(i) * time.Second)})
	}
	l := u.List()
	if len(l) != unknownSources {
		t.Fatalf("tracked %d sources, limit %d", len(l), unknownSources)
	}
	for _, s := range l {
		if s.Source == "10.0.0.0" {
			t.Fatal("the source that has been quiet the longest should have been dropped first")
		}
	}
}

func TestUnrecognizedConcurrent(t *testing.T) {
	u := NewUnrecognized()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				u.Add(Message{Source: fmt.Sprintf("s%d", i%40), Raw: "x", Received: parseNow})
				if i%97 == 0 {
					u.List()
				}
			}
		}(g)
	}
	wg.Wait()
	var total int64
	for _, s := range u.List() {
		total += s.Count
	}
	if total != 8*500 {
		t.Fatalf("lost counts: %d", total)
	}
}
