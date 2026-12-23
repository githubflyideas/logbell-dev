package syslog

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/kb"
)

// Recovery messages must not be treated as faults. The criterion is the vendor mnemonic suffix (_CLEAR, _RECOVER, ...),
// unrelated to the text rules in the event catalog, so it is not "setting and answering its own exam".
var recoveryMnemonic = regexp.MustCompile(`(?i)(_CLEARED?|_RECOVER(Y|ED|S)?|_RESUME[D]?|_NORMAL|_RESTORED?|_OVER|_RELEASED?)$`)

// These events mean "something went wrong"; the recovery of the same thing must not report again.
var faultEvents = []string{"port_down", "port_errdisable", "optic_alarm", "loop", "table_full", "arp_conflict",
	"fan_fail", "power_fail", "temp_high", "cpu_high", "mem_high", "ups_battery", "poe_fault"}

func TestKBRecoveryMessagesAreNotFaults(t *testing.T) {
	k, err := kb.Default()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	n, bad := 0, 0
	for _, m := range k.Messages {
		if !recoveryMnemonic.MatchString(m.Mnemonic) {
			continue
		}
		n++
		msg := Parse(fmt.Sprintf("<%d>Dec 10 10:00:00 sw %%%%10%s", 128+m.Severity, m.Example), "10.0.0.1", now)
		for _, f := range faultEvents {
			if msg.HasEvent(f) {
				bad++
				t.Errorf("recovery message treated as fault %s: %s/%s\n    %s", f, m.Module, m.Mnemonic, m.Example)
			}
		}
	}
	if n < 100 {
		t.Fatalf("only %d recovery messages found in the catalog, criterion broken?", n)
	}
	t.Logf("checked %d recovery messages, %d false positives", n, bad)
}

// Fault messages from the official manual must be recognized: these are verbatim H3C manual text, a miss is a missed alert.
func TestKBFaultMessagesAreDetected(t *testing.T) {
	k, _ := kb.Default()
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct{ module, mn, event string }{
		{"DEV", "POWER_FAILED", "power_fail"},
		{"DEV", "POWER_ABSENT", "power_fail"},
		{"DYINGGASP", "DYINGGASP", "power_fail"},
		{"DEV", "FAN_FAILED", "fan_fail"},
		{"DEV", "FAN_ABSENT", "fan_fail"},
		{"OPTMOD", "MODULE_OUT", "optic_alarm"},
		{"LPDT", "LPDT_LOOPED", "loop"},
		{"LPDT", "LPDT_VLAN_LOOPED", "loop"},
		{"DIAG", "CPU_MINOR_THRESHOLD", "cpu_high"},
		{"RADIUS", "RADIUS_AUTH_FAILURE", "login_fail"},
		{"TACACS", "TACACS_AUTH_FAILURE", "login_fail"},
		{"WEB", "LOGIN_FAILED", "login_fail"},
		{"LOGIN", "LOGIN_FAILED", "login_fail"},
		{"IFNET", "LINK_UPDOWN", ""}, // whether the sample is down or up is up to the sample; only check it does not crash
		{"STM", "STM_LINK_DOWN", ""},
	} {
		m, ok := k.Lookup("h3c", c.module, c.mn)
		if !ok {
			t.Errorf("catalog missing %s/%s", c.module, c.mn)
			continue
		}
		msg := Parse(fmt.Sprintf("<%d>Dec 10 10:00:00 sw %%%%10%s", 128+m.Severity, m.Example), "10.0.0.1", now)
		if c.event != "" && !msg.HasEvent(c.event) {
			t.Errorf("missed %s: %s/%s\n    %s\n    got %s", c.event, c.module, c.mn, m.Example, strings.Join(msg.Events, ","))
		}
	}
}

// Keyword entries are "executable": the sample must really trigger its declared event; harmless entries must trigger no fault event.
func TestKBKeywordEntriesAreExecutable(t *testing.T) {
	k, _ := kb.Default()
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	n := 0
	for _, m := range k.Messages {
		if !m.Keyword() {
			continue
		}
		n++
		line := fmt.Sprintf("<%d>Dec 10 10:00:00 host1 %s: %s", 8+m.Severity, m.Module, m.Example)
		msg := Parse(line, "10.0.0.1", now)
		if m.Event != "" {
			if !KnownEvent(m.Event) {
				t.Errorf("%s/%s declares nonexistent event %q", m.Module, m.Mnemonic, m.Event)
			} else if !msg.HasEvent(m.Event) {
				t.Errorf("%s/%s sample did not trigger %s\n    %s\n    got %v", m.Module, m.Mnemonic, m.Event, line, msg.Events)
			}
		}
		if m.Benign {
			for _, f := range faultEvents {
				if msg.HasEvent(f) {
					t.Errorf("harmless entry %s/%s triggered fault event %s", m.Module, m.Mnemonic, f)
				}
			}
		}
	}
	if n < 15 {
		t.Fatalf("only %d keyword entries", n)
	}
}
