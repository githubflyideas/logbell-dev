package syslog

import (
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.Local)
	cases := []struct {
		line, host, vendor, module, mnemonic, level, msg string
	}{
		{"<187>Dec  4 09:59:58 core-sw1 %BGP-5-ADJCHANGE: neighbor 10.0.0.1 Down BGP Notification sent",
			"core-sw1", "cisco", "BGP", "ADJCHANGE", "notice", "neighbor 10.0.0.1 Down BGP Notification sent"},
		{"<189>123: *Dec  4 09:59:58.123: %LINEPROTO-5-UPDOWN: Line protocol on Interface Gi0/1, changed state to down",
			"", "cisco", "LINEPROTO", "UPDOWN", "notice", "Line protocol on Interface Gi0/1, changed state to down"},
		{"<188>Dec  4 2026 09:59:58 HW-S5700 %%01IFNET/4/LINK_STATE(l)[12]:The line protocol IP on the interface GigabitEthernet0/0/1 has entered the DOWN state.",
			"HW-S5700", "huawei", "IFNET", "LINK_STATE", "warning", "The line protocol IP on the interface GigabitEthernet0/0/1 has entered the DOWN state."},
		{"<188>Dec  4 09:59:58 2026 H3C-S6800 %%10IFNET/3/PHY_UPDOWN: Physical state on the interface Ten-GigabitEthernet1/0/1 changed to down.",
			"H3C-S6800", "h3c", "IFNET", "PHY_UPDOWN", "error", "Physical state on the interface Ten-GigabitEthernet1/0/1 changed to down."},
		{"<34>1 2026-12-04T09:59:58Z srv1 sshd 123 - - Failed password for root",
			"srv1", "", "sshd", "", "crit", "Failed password for root"},
		{"just some text", "", "", "", "", "info", "just some text"},
	}
	for _, c := range cases {
		m := Parse(c.line, "10.0.0.9", now)
		if (c.host != "" && m.Host != c.host) || m.Vendor != c.vendor || m.Module != c.module ||
			m.Mnemonic != c.mnemonic || m.Level != c.level || m.Message != c.msg {
			t.Errorf("Parse(%q)\n got host=%q vendor=%q module=%q mn=%q level=%q msg=%q", c.line,
				m.Host, m.Vendor, m.Module, m.Mnemonic, m.Level, m.Message)
		}
	}
}
