package syslog

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/kb"
)

// Recognition measured on the vendor's own documentation, not on samples we wrote: the H3C log
// message references in internal/kb (2525 messages, each with the module, mnemonic and severity
// the vendor documents). Each example is sent the way a switch sends it.
//
// The floors below are frozen at the value measured when they were set. Raising a floor is
// fine; lowering one means recognition got worse and needs its own review.
const (
	officialSpecificFloor = 249 // severity 0-3 messages (397) tagged with a specific event, not only "error or above"
	vpnDownCeiling        = 6   // vpn_down hits, each checked by hand to be a tunnel or SA going away (was 258, mostly false positives)
)

func officialH3C(t *testing.T) []kb.Message {
	t.Helper()
	k, err := kb.Default()
	if err != nil {
		t.Fatal(err)
	}
	var out []kb.Message
	for _, m := range k.Messages {
		if m.Vendor == "h3c" && m.Example != "" {
			out = append(out, m)
		}
	}
	if len(out) < 2500 {
		t.Fatalf("official H3C corpus shrank to %d messages", len(out))
	}
	return out
}

func parseOfficial(m kb.Message) Message {
	return Parse(fmt.Sprintf("<%d>Dec  4 10:00:00 2026 SW-CORE-01 %%%%10%s", 23*8+m.Severity, m.Example), "10.0.0.1", time.Now())
}

func specific(p Message) bool {
	for _, e := range p.Events {
		if !strings.HasSuffix(e, "_or_above") && e != "emergency" {
			return true
		}
	}
	return false
}

// Every official example parses to the documented module, mnemonic and severity.
func TestOfficialH3CParsesExactly(t *testing.T) {
	for _, m := range officialH3C(t) {
		p := parseOfficial(m)
		if !p.Recognized() || !strings.EqualFold(p.Module, m.Module) || !strings.EqualFold(p.Mnemonic, m.Mnemonic) || p.Severity != m.Severity {
			t.Errorf("%s/%s/%d parsed as %s/%s/%d: %s", m.Module, m.Mnemonic, m.Severity, p.Module, p.Mnemonic, p.Severity, m.Example)
		}
	}
}

// Serious messages (severity 0-3) get a specific event, so a rule can name what broke.
func TestOfficialH3CSeriousGetSpecificEvents(t *testing.T) {
	n, tagged := 0, 0
	for _, m := range officialH3C(t) {
		if m.Severity > 3 {
			continue
		}
		n++
		if specific(parseOfficial(m)) {
			tagged++
		}
	}
	t.Logf("severity 0-3: %d of %d carry a specific event (%.0f%%)", tagged, n, 100*float64(tagged)/float64(n))
	if tagged < officialSpecificFloor {
		t.Fatalf("specific events on serious messages fell to %d, floor %d", tagged, officialSpecificFloor)
	}
}

// vpn_down fires only on tunnels and security associations going away, never on configuration
// failures ("Failed to create shortcut"), deletions of SSL VPN settings or "VPN name" labels.
func TestOfficialH3CVPNDownPrecision(t *testing.T) {
	hits := 0
	for _, m := range officialH3C(t) {
		p := parseOfficial(m)
		if !p.HasEvent("vpn_down") {
			continue
		}
		hits++
		if m.Module == "SSLVPN" || strings.Contains(strings.ToLower(m.Example), "failed to") {
			t.Errorf("vpn_down on a configuration message: %s", m.Example)
		}
	}
	t.Logf("vpn_down hits: %d", hits)
	if hits > vpnDownCeiling {
		t.Fatalf("vpn_down fires on %d official messages, ceiling %d: check the new hits by hand", hits, vpnDownCeiling)
	}
}

// Official examples of the hardware classes each map to their event, and their "cleared" or
// "recovers" counterparts do not.
func TestOfficialH3CHardwareEvents(t *testing.T) {
	want := map[string]string{
		"BOARD_STATE_FAULT": "hw_fault", "BOARD_FATALALARM_OCCUR": "hw_fault", "SUBCARD_FAULT": "hw_fault", "BOARD_REMOVED": "hw_fault",
		"VOLTAGE_ALARM_OCCUR": "hw_fault", "POWER_MONITOR_FAILED": "hw_fault", "VCHK_VERSION_INCOMPATIBLE": "hw_fault", "LOAD_FAILED": "hw_fault",
		"IF_BUFFER_IN_DISCARD": "buffer_drop", "IF_INGRESS_AGING_DROP": "buffer_drop", "MBUF_DATA_BLOCK_CREATE_FAIL": "buffer_drop", "DBL_FREE": "buffer_drop",
		"MAD_DETECT": "stack_split", "STM_SOMER_CHECK": "stack_split", "IF_LINKFLAP_DETECTED": "port_flap",
		"RESMON_USEDUP": "table_full", "RESMON_SEVERE": "table_full", "ATK_IP4_UDP_FLOOD": "ids_attack",
		"IKE_P1_SA_TERMINATE": "vpn_down", "IPSEC_SA_TERMINATE": "vpn_down", "TUNNEL_PHY_UPDOWN": "vpn_down",
	}
	none := []string{"BOARD_ALARM_CLEAR", "VOLTAGE_ALARM_CLEAR", "VOLTAGE_FATALALARM_CLEAR", "IF_BUFFER_IN_DISCARD_RESUME", "IF_INGRESS_AGING_DROP_RESUME",
		"STM_LOGIC_PORT_LINK_ERR_RECOVER", "SSLVPN_DEL_GATEWAY_FAILED", "ARP_LOCALPROXY_ENABLE_FAILED", "ETHMLAG_MAC_INEFFECTIVE", "CWS_AP_DOWN"}
	seen := map[string]bool{}
	for _, m := range officialH3C(t) {
		p := parseOfficial(m)
		if ev, ok := want[m.Mnemonic]; ok {
			seen[m.Mnemonic] = true
			if !p.HasEvent(ev) {
				t.Errorf("%s: want %s, got %v (%s)", m.Mnemonic, ev, p.Events, m.Example)
			}
		}
		for _, n := range none {
			if m.Mnemonic == n {
				seen[n] = true
				for _, ev := range []string{"hw_fault", "buffer_drop", "stack_split", "vpn_down"} {
					if p.HasEvent(ev) {
						t.Errorf("%s must not be %s: %s", n, ev, m.Example)
					}
				}
			}
		}
	}
	for k := range want {
		if !seen[k] {
			t.Errorf("official example %s missing from the corpus", k)
		}
	}
	for _, k := range none {
		if !seen[k] {
			t.Errorf("official example %s missing from the corpus", k)
		}
	}
}

// Forwarding-chip failures. The H3C references have no such example, so these lines are written by
// us in the shape vendors use; they are not official samples.
func TestForwardingChipFaults(t *testing.T) {
	fault := []string{
		"<186>Dec  4 10:00:00 2026 SW %%10DRV/2/DRV_CHIP: Chip 1 on slot 2 failed, forwarding stopped.",
		"<187>Dec  4 10:00:00 sw01 %ASIC-3-ERROR: ASIC 0 parity error detected, resetting",
		"<186>Dec  4 10:00:00 sw01 fpc0 PFE 0: packet processor not responding",
		"<187>Dec  4 10:00:00 sw01 %PLATFORM-3-ECC_ERR: ECC uncorrectable error on forwarding engine 1",
		"<186>Dec  4 10:00:00 sw01 SERDES lane 3 on slot 1 fault",
	}
	for _, l := range fault {
		p := Parse(l, "10.0.0.1", time.Now())
		if !p.HasEvent("chip_fault") {
			t.Errorf("want chip_fault: %s (%v)", l, p.Events)
		}
		if p.Light != "unverified" {
			t.Errorf("an unverified event must show as light, got %q: %s", p.Light, l)
		}
	}
	ok := []string{
		"<190>Dec  4 10:00:00 sw01 %ASIC-6-INFO: ASIC 0 initialized",
		"<190>Dec  4 10:00:00 sw01 chip 1 parity error cleared",
		"<190>Dec  4 10:00:00 2026 SW %%10QOS/4/QOS_IFA_CONFIG_FAIL: -Slot=2; Failed to configure the device ID.",
	}
	for _, l := range ok {
		if p := Parse(l, "10.0.0.1", time.Now()); p.HasEvent("chip_fault") || p.HasEvent("hw_fault") {
			t.Errorf("must not be a chip or hardware fault: %s", l)
		}
	}
}

// Board buffers: congestion and drops are faults, the "cleared" line is not.
func TestBufferDrops(t *testing.T) {
	if p := Parse("<188>Dec  4 10:00:00 sw01 Egress buffer overflow on slot 1, packets dropped", "10.0.0.1", time.Now()); !p.HasEvent("buffer_drop") {
		t.Errorf("egress overflow: %v", p.Events)
	}
	if p := Parse("<189>Dec  4 10:00:00 2026 SW %%10IFNET/5/IF_BUFFER_CONGESTION_CLEAR: Ingress congestion on queue 1 of GigabitEthernet1/0/1 is cleared. 1000 packets are discarded.", "10.0.0.1", time.Now()); p.HasEvent("buffer_drop") {
		t.Errorf("cleared congestion must not be a fault: %v", p.Events)
	}
}

// Recoveries, configuration operations and unverified events show as the lightest entries; real faults do not.
func TestLightLogs(t *testing.T) {
	cases := map[string]string{
		"BOARD_ALARM_CLEAR": "recovery", "IF_BUFFER_IN_DISCARD_RESUME": "recovery", "VOLTAGE_FATALALARM_CLEAR": "recovery",
		"SSLVPN_DEL_GATEWAY_FAILED": "config", "SSLVPN_CFG_TIMEOUTIDLE_FAILED": "config", "SSLVPN_DEL_REFERURLITEM": "config",
		"ARP_LOCALPROXY_ENABLE_FAILED": "config", "QOS_IFA_CONFIG_FAIL": "config",
		"BOARD_STATE_FAULT": "", "IF_BUFFER_IN_DISCARD": "", "MAD_DETECT": "", "IPSEC_SA_TERMINATE": "", "LINK_UPDOWN": "",
	}
	seen := map[string]bool{}
	for _, m := range officialH3C(t) {
		want, ok := cases[m.Mnemonic]
		if !ok || seen[m.Mnemonic] {
			continue
		}
		seen[m.Mnemonic] = true
		if p := parseOfficial(m); p.Light != want {
			t.Errorf("%s: light %q, want %q (%s)", m.Mnemonic, p.Light, want, m.Example)
		}
	}
	for k := range cases {
		if !seen[k] {
			t.Errorf("official example %s missing", k)
		}
	}
	// Light is not stored: a log read back gets it again.
	m := Parse("<187>Dec  4 10:00:00 sw01 ASIC 0 parity error detected", "10.0.0.1", time.Now())
	m.Light = ""
	m.SetLight()
	if m.Light != "unverified" {
		t.Errorf("SetLight: %q", m.Light)
	}
}
