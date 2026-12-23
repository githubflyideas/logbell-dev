package syslog

import "testing"

// Per-case regression for security-gateway events: load balancing, IDS/IPS, anti-DDoS, session table, SSL VPN, stacking and CRC.
type securityEventCase struct {
	event string
	line  string
}

var securityEventCases = []securityEventCase{
	{
		event: "a10_slb_down",
		line:  `<187>Dec 10 10:00:00 a10 slb: real server 10.0.0.5 health check down`,
	},
	{
		event: "a10_slb_down",
		line:  `<187>Dec 10 10:00:00 a10 ACOS: SLB server node-2 marked down`,
	},
	{
		event: "a10_vip_down",
		line:  `<187>Dec 10 10:00:00 a10 slb: virtual server vip-web is down`,
	},
	{
		event: "a10_vip_down",
		line:  `<187>Dec 10 10:00:00 a10 ACOS: VIP 203.0.113.10 unavailable`,
	},
	{
		event: "ids_attack",
		line:  `<187>Dec 10 10:00:00 ids suricata: alert signature ET EXPLOIT attempt blocked`,
	},
	{
		event: "ids_attack",
		line:  `<187>Dec 10 10:00:00 fw ips: intrusion attack detected and dropped`,
	},
	{
		event: "ddos_flood",
		line:  `<186>Dec 10 10:00:00 fw1 ddos: SYN flood attack detected on 198.51.100.10, traffic clean started`,
	},
	{
		event: "ddos_flood",
		line:  `<186>Dec 10 10:00:00 fw1 anti-ddos: UDP flood threshold exceeded, scrubbing started`,
	},
	{
		event: "fw_session_full",
		line:  `<187>Dec 10 10:00:00 fw1 nat: session table limit exceeded, dropping new flow`,
	},
	{
		event: "fw_session_full",
		line:  `<187>Dec 10 10:00:00 fw1 firewall: session table full, new connections dropped`,
	},
	{
		event: "sslvpn_limit",
		line:  `<188>Dec 10 10:00:00 vpn sslvpn: concurrent session limit reached`,
	},
	{
		event: "sslvpn_auth_fail",
		line:  `<188>Dec 10 10:00:00 vpn sslvpn: authentication failed for user bob`,
	},
	{
		event: "stack_split",
		line:  `<186>Dec 10 10:00:00 sw1 stack: stack split detected, member 2 offline`,
	},
	{
		event: "stack_split",
		line:  `<186>Dec 10 10:00:00 sw1 mlag: peer link down, mlag split detected`,
	},
	{
		event: "port_crc_error",
		line:  `<188>Dec 10 10:00:00 sw1 ifnet: GigabitEthernet1/0/2 CRC error rate exceeded threshold`,
	},
	{
		event: "port_crc_error",
		line:  `<188>Dec 10 10:00:00 sw1 ifnet: interface Gi1/0/3 input errors rising, FCS error high`,
	},
}

func TestSecurityEventCases(t *testing.T) {
	for _, c := range securityEventCases {
		t.Run(c.event, func(t *testing.T) {
			evs := events(c.line)
			if !hasEv(evs, c.event) {
				t.Errorf("did not recognize %s, got %v: %s", c.event, evs, c.line)
			}
		})
	}
}

func TestSecurityEventsDoNotFireOnBenign(t *testing.T) {
	benign := []string{
		"<190>Dec 10 10:00:00 fw1: session table utilization 42 percent, normal",
		"<190>Dec 10 10:00:00 a10 slb: real server 10.0.0.5 health check up",
		"<190>Dec 10 10:00:00 vpn sslvpn: user alice login succeeded",
		"<190>Dec 10 10:00:00 sw1 stack: member 2 online, stack stable",
		"<190>Dec 10 10:00:00 sw1 ifnet: GigabitEthernet1/0/2 CRC errors 0",
	}
	watch := []string{"fw_session_full", "a10_slb_down", "sslvpn_auth_fail", "stack_split", "port_crc_error"}
	for _, line := range benign {
		evs := events(line)
		for _, id := range watch {
			if hasEv(evs, id) {
				t.Errorf("plain log false-positived %s: %s", id, line)
			}
		}
	}
}
