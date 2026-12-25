package syslog

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// A log that says something is back must give the same identifier as the one that said it was gone, in every format.
func TestDownAndUpNameTheSameThing(t *testing.T) {
	for _, c := range []struct{ name, down, up, want string }{
		{"Cisco port", "<187>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down",
			"<189>Dec  4 10:05:00 SW1 %LINEPROTO-5-UPDOWN: Line protocol on Interface Gi1/0/1, changed state to up", "10.0.0.1|sw1 port gi1/0/1"},
		{"Huawei port", "<188>Dec  4 2026 10:00:00 HW1 %%01IFPDT/4/IF_STATE(l)[1]:Interface GigabitEthernet0/0/1 has turned into DOWN state.",
			"<188>Dec  4 2026 10:01:00 HW1 %%01IFPDT/4/IF_STATE(l)[2]:Interface GigabitEthernet0/0/1 has turned into UP state.", "10.0.0.1|hw1 port gi0/0/1"},
		{"Cisco BGP", "<187>Dec  4 10:00:00 r1 %BGP-5-ADJCHANGE: neighbor 10.9.0.1 Down BGP Notification sent",
			"<189>Dec  4 10:00:00 r1 %BGP-5-ADJCHANGE: neighbor 10.9.0.1 Up", "10.0.0.1|r1 bgp 10.9.0.1"},
		{"Cisco BGP over IPv6", "<187>Dec  4 10:00:00 r1 %BGP-5-ADJCHANGE: neighbor 2001:DB8:0::1 Down Peer closed the session",
			"<189>Dec  4 10:00:00 r1 %BGP-5-ADJCHANGE: neighbor 2001:db8::1 Up", "10.0.0.1|r1 bgp 2001:db8::1"},
		{"Juniper BGP", "<28>Dec  4 10:00:00 mx rpd[1]: BGP_PEER_STATE_CHANGED: BGP peer 10.9.0.1 (External AS 65001) changed state from Established to Idle (event HoldTime)",
			"<28>Dec  4 10:00:00 mx rpd[1]: BGP_PEER_STATE_CHANGED: BGP peer 10.9.0.1 (External AS 65001) changed state from OpenConfirm to Established", "10.0.0.1|mx bgp 10.9.0.1"},
		{"Cisco OSPF", "<189>Dec  4 10:00:00 r1 %OSPF-5-ADJCHG: Process 1, Nbr 10.9.0.2 on Gi0/1 from FULL to DOWN, Neighbor Down: Dead timer expired",
			"<189>Dec  4 10:00:00 r1 %OSPF-5-ADJCHG: Process 1, Nbr 10.9.0.2 on Gi0/1 from LOADING to FULL, Loading Done", "10.0.0.1|r1 ospf 10.9.0.2"},
	} {
		now := time.Now()
		down, up := Parse(c.down, "10.0.0.1", now), Parse(c.up, "10.0.0.1", now)
		if got := down.Down(); !slices.Contains(got, c.want) || len(down.Up()) != 0 {
			t.Errorf("%s: down reports %q (up %q), want %q; events %v", c.name, got, down.Up(), c.want, down.Events)
		}
		if got := up.Up(); !slices.Contains(got, c.want) || len(up.Down()) != 0 {
			t.Errorf("%s: up reports %q (down %q), want %q; events %v", c.name, got, up.Down(), c.want, up.Events)
		}
	}
}

// Devices behind one relay share an address; the same port of another one must not end the incident.
func TestFaultsNameTheDevice(t *testing.T) {
	a := Parse("<189>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to up", "10.0.0.1", time.Now())
	b := Parse("<189>Dec  4 10:00:00 sw2 %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to up", "10.0.0.1", time.Now())
	c := Parse("<189>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to up", "10.0.0.2", time.Now())
	if a.Up()[0] == b.Up()[0] || a.Up()[0] == c.Up()[0] {
		t.Fatalf("%q %q %q", a.Up(), b.Up(), c.Up())
	}
}

// Without a name there is nothing to wait for.
func TestNoFaultWithoutAName(t *testing.T) {
	for _, m := range []Message{
		{Events: []string{"port_down"}},
		{Events: []string{"bgp_down"}, Message: "BGP session down"},
		{Events: []string{"bgp_down"}, Message: "BGP neighbor core-router lost"},
		{Events: []string{"reboot", "loop", "vpn_down"}, Message: "peer 10.0.0.1"},
	} {
		if got := append(m.Down(), m.Up()...); len(got) != 0 {
			t.Errorf("%v %q: %q", m.Events, m.Message, got)
		}
	}
	for text, want := range map[string]string{
		"neighbor=10.0.0.1:179, state idle":                 "10.0.0.1",
		"(NeighborAddress=10.0.0.2, Interface=Gi0/1)":       "10.0.0.2",
		"neighbor fe80::1%eth0 down":                        "fe80::1",
		"address 10.0.0.1 lost its peer":                    "",
		strings.Repeat("x", classifyMax) + " peer 10.0.0.9": "",
	} {
		m := Message{Message: text}
		if got := m.neighbor(); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}
