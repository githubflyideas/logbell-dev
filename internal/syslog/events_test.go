package syslog

import (
	"strings"
	"testing"
	"time"
)

func TestEvents(t *testing.T) {
	now := time.Now()
	cases := []struct {
		line    string
		want    []string // must contain
		notWant []string // must not contain
		fields  map[string]string
	}{
		// ports
		{"<189>Dec  4 10:00:00 sw1 %LINEPROTO-5-UPDOWN: Line protocol on Interface Gi1/0/1, changed state to down", []string{"port_down"}, []string{"port_up", "bgp_down"}, nil},
		{"<189>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to up", []string{"port_up"}, []string{"port_down"}, nil},
		{"<189>Dec  4 10:00:00 sw1 %LINK-5-CHANGED: Interface Gi1/0/2, changed state to administratively down", []string{"port_admin_down"}, []string{"port_down"}, nil},
		{"<188>Dec  4 2026 10:00:00 HW %%01IFNET/4/LINK_STATE(l)[12]:The line protocol IP on the interface GigabitEthernet0/0/1 has entered the DOWN state.", []string{"port_down"}, nil, nil},
		{"<28>Dec  4 10:00:00 mx mib2d[1]: SNMP_TRAP_LINK_DOWN: ifIndex 532, ifAdminStatus up(1), ifOperStatus down(2), ifName ge-0/0/1", []string{"port_down"}, []string{"port_admin_down"}, nil},
		{"<187>Dec  4 10:00:00 sw1 %PM-4-ERR_DISABLE: bpduguard error detected on Gi0/5, putting Gi0/5 in err-disable state", []string{"port_errdisable"}, nil, nil},
		// routing protocols: transitions judged by target state
		{"<187>Dec  4 10:00:00 r1 %BGP-5-ADJCHANGE: neighbor 10.0.0.1 Down BGP Notification sent", []string{"bgp_down"}, []string{"bgp_up", "port_down"}, nil},
		{"<189>Dec  4 10:00:00 r1 %BGP-5-ADJCHANGE: neighbor 10.0.0.1 Up", []string{"bgp_up"}, []string{"bgp_down"}, nil},
		{"<28>Dec  4 10:00:00 mx rpd[1]: BGP_PEER_STATE_CHANGED: BGP peer 10.0.0.1 (External AS 65001) changed state from Established to Idle (event HoldTime)", []string{"bgp_down"}, []string{"bgp_up"}, nil},
		{"<28>Dec  4 10:00:00 mx rpd[1]: BGP_PEER_STATE_CHANGED: BGP peer 10.0.0.1 (External AS 65001) changed state from OpenConfirm to Established", []string{"bgp_up"}, []string{"bgp_down"}, nil},
		{"<189>Dec  4 10:00:00 r1 %OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 on Gi0/1 from FULL to DOWN, Neighbor Down: Dead timer expired", []string{"ospf_down"}, []string{"ospf_up"}, nil},
		{"<189>Dec  4 10:00:00 r1 %OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 on Gi0/1 from LOADING to FULL, Loading Done", []string{"ospf_up"}, []string{"ospf_down"}, nil},
		{"<188>Dec  4 2026 10:00:00 HW %%01OSPF/3/NBR_CHG_DOWN(l)[1]:Neighbor event:neighbor state changed to Down. (ProcessId=1, NeighborAddress=10.0.0.2, NeighborEvent=KillNbr, NeighborPreviousState=Full, NeighborCurrentState=Down)", []string{"ospf_down"}, []string{"ospf_up"}, nil},
		// server out-of-band management (BMC): iLO UPI error (source: catalog bmc.json)
		// hardware, security
		{"<186>Dec  4 10:00:00 sw1 %PLATFORM-2-PS_FAIL: Power supply 1 failed", []string{"power_fail", "crit_or_above"}, nil, nil},
		{"<189>Dec  4 10:00:00 sw1 %SYS-5-RESTART: System restarted --", []string{"reboot"}, nil, nil},
		{"<188>Dec  4 10:00:00 sw1 %SW_MATM-4-MACFLAP_NOTIF: Host 0011.2233.4455 in vlan 10 is flapping between port Gi0/1 and port Gi0/2", []string{"loop"}, nil, nil},
		{"<188>Dec  4 10:00:00 sw1 %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 10.9.9.9] [localport: 22] [Reason: Login Authentication Failed]", []string{"login_fail"}, []string{"login_ok"},
			map[string]string{"user": "admin", "src_ip": "10.9.9.9"}},
		{"<86>Dec  4 10:00:00 srv sshd[11]: Failed password for invalid user oracle from 203.0.113.5 port 51234 ssh2", []string{"login_fail"}, nil,
			map[string]string{"user": "oracle", "src_ip": "203.0.113.5"}},
		{"<86>Dec  4 10:00:00 srv sshd[11]: Accepted password for root from 203.0.113.5 port 51234 ssh2", []string{"login_ok"}, []string{"login_fail"},
			map[string]string{"user": "root", "src_ip": "203.0.113.5"}},
		{"<188>Dec  4 2026 10:00:00 HW %%01SSH/5/SSH_USER_LOGIN_FAIL(s)[1]:The SSH user failed to login. (ServiceType=stelnet, FailedReason=Password authentication failed, UserName=admin, UserAddress=10.8.8.8, VPNInstanceName=)", []string{"login_fail"}, nil,
			map[string]string{"user": "admin", "src_ip": "10.8.8.8"}},
		{"<28>Dec  4 10:00:00 mx sshd[1]: SSHD_LOGIN_FAILED: Login failed for user 'admin' from host '10.7.7.7'", []string{"login_fail"}, nil,
			map[string]string{"user": "admin", "src_ip": "10.7.7.7"}},
		{"<189>Dec  4 10:00:00 sw1 %SYS-5-CONFIG_I: Configured from console by admin on vty0 (10.1.1.1)", []string{"config_change"}, nil, nil},
		// state is the first known state word: trailing notes do not change direction
		{"<28>Dec  4 10:00:00 mx rpd[1]: BGP_PEER_STATE_CHANGED: BGP peer 10.0.0.1 changed state from Established to Idle (event HoldTime, failover to standby)", []string{"bgp_down"}, []string{"bgp_up"}, nil},
		{"<28>Dec  4 10:00:00 mx rpd[1]: BGP_PEER_STATE_CHANGED: BGP peer connected to peer 10.0.0.1 changed state from OpenConfirm to Established", []string{"bgp_up"}, []string{"bgp_down"}, nil},
		// events relying only on generic words were removed: these logs get no event tag
		{"<190>Dec  4 10:00:00 fw1 policy deny tcp 10.0.0.1 -> 10.0.0.2", nil, []string{"acl_deny"}, nil},
		{"<190>Dec  4 10:00:00 srv app: request timeout after scan", nil, []string{"timeout", "attack"}, nil},
		// multi-vendor field additions: missed detections and false positives
		// MikroTik RouterOS (real logs from the manual and forums)
		{"<14>Dec  4 10:00:00 MikroTik interface,info: ether1 link down", []string{"port_down"}, []string{"port_up"}, nil},
		{"<14>Dec  4 10:00:00 MikroTik interface,info: ether1 link up (speed 1G, full duplex)", []string{"port_up"}, []string{"port_down"}, nil},
		{"<11>Dec  4 10:00:00 MikroTik system,error,critical: login failure for user admin via local", []string{"login_fail"}, nil, nil},
		// HP / Aruba ProCurve (real logs from the HPE community)
		{"<14>Dec  4 10:00:00 172.16.22.1 ports: port 20 is now off-line", []string{"port_down"}, []string{"port_up"}, nil},
		{"<14>Dec  4 10:00:00 172.16.22.1 ports: port 20 is now on-line", []string{"port_up"}, []string{"port_down"}, nil},
		{"<12>Dec  4 10:00:00 172.16.22.1 FFI: port 24-Excessive Broadcasts", []string{"loop"}, nil, nil},
		// Cisco port security / MAC flapping (original text from the Cisco community and official docs)
		{"<130>Dec  4 10:00:00 sw1 123: %PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address 6416.8dbb.930e on port FastEthernet1/0/42.", []string{"port_errdisable"}, nil, nil},
		{"<132>Dec  4 10:00:00 sw1 123: %SW_MATM-4-MACFLAP_NOTIF: Host 0011.2233.4455 in vlan 10 is flapping between port Gi1/0/10 and port Po1", []string{"loop"}, nil, nil},
		// Linux servers: original text from public Red Hat, Ubuntu, Intel, Cloudflare, NVIDIA material
		{"<6>Dec  4 10:00:00 srv1 kernel: ixgbe 0000:07:00.0 enp7s0: NIC Link is Down", []string{"port_down"}, []string{"port_up"}, nil},
		{"<6>Dec  4 10:00:00 srv1 kernel: ixgbe 0000:07:00.0 enp7s0: NIC Link is Up 10 Gbps, Flow Control: RX/TX", []string{"port_up"}, []string{"port_down"}, nil},
		{"<85>Dec  4 10:00:00 web1 sudo: pam_unix(sudo:auth): authentication failure; logname=bob uid=1000 euid=0 tty=/dev/pts/0 ruser=bob rhost=  user=bob", []string{"login_fail"}, nil, nil},
		{"<85>Dec  4 10:00:00 web1 sudo: bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/ls", []string{"login_fail"}, nil, nil},
		// Linux services and auth (original formats from nginx source / Red Hat / Dovecot / vsftpd / OpenSSH)
		{"<3>Dec  4 10:00:00 web1 nginx: 2026/12/04 10:00:00 [error] 123#0: *1 user \"admin\": password mismatch, client: 192.0.2.10, server: example.com, request: \"GET / HTTP/1.1\", host: \"example.com\"", []string{"login_fail"}, nil, nil},
		{"<38>Dec  4 10:00:00 web1 sshd[9]: error: maximum authentication attempts exceeded for invalid user admin from 192.0.2.10 port 22 ssh2 [preauth]", []string{"login_fail"}, nil, nil},
		{"<38>Dec  4 10:00:00 web1 sshd[9]: Disconnecting: Too many authentication failures for root [preauth]", []string{"login_fail"}, nil, nil},
		{"<38>Dec  4 10:00:00 mail1 dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<bob>, method=PLAIN, rip=192.0.2.10, lip=192.0.2.1, TLS", []string{"login_fail"}, nil, nil},
		{"<38>Dec  4 10:00:00 ftp1 vsftpd: [pid 1234] [bob] FAIL LOGIN: Client \"192.0.2.10\"", []string{"login_fail"}, nil, nil},
		// relay rejection is not a login failure (it is spam being refused)
		{"<38>Dec  4 10:00:00 mail1 postfix/smtpd[1]: NOQUEUE: reject: RCPT from unknown[192.0.2.10]: 554 5.7.1 <a@b.com>: Relay access denied; from=<x@y.com> to=<a@b.com> proto=ESMTP", nil, []string{"login_fail"}, nil},
		{"<38>Dec  4 10:00:00 mail1 postfix/smtpd[1]: warning: unknown[192.0.2.10]: SASL LOGIN authentication failed: UGFzc3dvcmQ6", []string{"login_fail"}, nil, nil},
		// program crash
		// hardware error
		// disk and filesystem
		// CPU thermal throttling
		{"<4>Dec  4 10:00:00 db1 kernel: CPU0: Core temperature above threshold, cpu clock throttled (total events = 1)", []string{"temp_high"}, nil, nil},
		{"<186>Dec  4 10:00:00 sw1 123: %PLATFORM_ENV-1-FAN: Faulty fan detected", []string{"fan_fail"}, nil, nil},
		{"<186>Dec  4 10:00:00 sw1 123: %PLATFORM_ENV-1-TEMP: Abnormal temperature detected", []string{"temp_high"}, nil, nil},
		{"<188>Dec  4 10:00:00 sw1 123: %PHY-4-SFP_NOT_SUPPORTED: The SFP in Gi1/1/1 is not supported", []string{"optic_alarm"}, nil, nil},
		{"<188>Dec  4 10:00:00 sw1 123: %PHY-4-UNSUPPORTED_TRANSCEIVER: Unsupported transceiver found in Gi0/1", []string{"optic_alarm"}, nil, nil},
		{"<187>Dec  4 10:00:00 sw1 123: %ETHCNTR-3-LOOP_BACK_DETECTED: Loop-back detected on GigabitEthernet0/1.", []string{"loop"}, nil, nil},
		{"<188>Dec  4 10:00:00 sw1 123: %STORM_CONTROL-3-SHUTDOWN: A packet storm was detected on Gi1/0/3. The interface has been disabled.", []string{"loop"}, nil, nil},
		{"<189>Dec  4 10:00:00 h3c %%10BFD/5/BFD_CHANGE_FSM: Sess[10.0.0.1/10.0.0.2,LD/RD:1/2,Interface:Vlan10,SessType:Ctrl,LinkType:INET], Ver:Ver1, Sta: UP->DOWN, Diag: 1 (Control Detection Time Expired)", []string{"bfd_down"}, nil, nil},
		{"<189>Dec  4 10:00:00 h3c %%10ARP/5/ARP_DUPLICATE_IPADDR_DETECT: Detected an IP address conflict. The device with MAC address 0000-1111-2222 connected to Vlan-interface10 is using the same IP address 10.0.0.5 as the local device.", []string{"arp_conflict"}, nil, nil},
		{"<189>Dec  4 10:00:00 mx1 rpd[2299]: RPD_LDP_NBRDOWN: LDP neighbor 10.0.0.2 (lo0.0) is down", []string{"ldp_down"}, nil, nil},
		{"<189>Dec  4 10:00:00 mx1 rpd[2299]: RPD_LDP_NBRUP: LDP neighbor 10.0.0.2 (lo0.0) is up", nil, []string{"ldp_down"}, nil},
		{"<189>Dec  4 10:00:00 hw %%01SHELL/5/LOGIN(s):The user succeeded in logging in to VTY0.", []string{"login_ok"}, []string{"login_fail"}, nil},
		{"<189>Dec  4 10:00:00 c1 123: %ILPOWER-5-IEEE_DISCONNECT: Interface Gi1/0/7: PD removed", nil, []string{"poe_fault"}, nil},
		{"<189>Dec  4 10:00:00 c1 123: %ILPOWER-3-CONTROLLER_PORT_ERR: Controller port error, Interface Gi1/0/7: Power Controller reports power Imax error detected", []string{"poe_fault"}, nil, nil},
		{"<189>Dec  4 10:00:00 c1 123: %TRANSCEIVER-3-NOT_COMPATIBLE: Transceiver module in Gi1/0/1 is not compatible", []string{"optic_alarm"}, nil, nil},
		{"<189>Dec  4 10:00:00 hw %%01DEVM/4/hwPowerInvalid(t): Power supply 1 is invalid", []string{"power_fail"}, nil, nil},
		{"<189>Dec  4 10:00:00 c1 123: %SYS-3-CPUHOG: Task is running for (2000)msecs", []string{"cpu_high"}, nil, nil},
		{"<189>Dec  4 10:00:00 hw interface GigabitEthernet0/0/1 is not down, bandwidth recovered", nil, []string{"port_down"}, nil},
		{"<86>Dec  4 10:00:00 srv sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2", []string{"login_fail"}, nil, map[string]string{"interface": ""}},
		// A10 load balancing, SSL VPN, IDS/IPS, DDoS, firewall and stack error packets
		{"<188>Dec  4 10:00:00 a10-lb1 a10logd: [SLB] Server 10.1.2.3 port 80 is down, health check fail", []string{"a10_slb_down"}, nil, nil},
		{"<187>Dec  4 10:00:00 a10-lb1 a10logd: [SLB] Virtual server vip-web is unavailable", []string{"a10_vip_down"}, nil, nil},
		{"<188>Dec  4 10:00:00 vpn1 sslvpn: SSLVPN concurrent session limit reached (max 2000)", []string{"sslvpn_limit"}, nil, nil},
		{"<188>Dec  4 10:00:00 vpn1 sslvpn: user alice auth failed, invalid certificate", []string{"sslvpn_auth_fail"}, nil, nil},
		{"<186>Dec  4 10:00:00 ids1 ips: High severity SQL injection attack detected and blocked from 203.0.113.9", []string{"ids_attack"}, nil, nil},
		{"<186>Dec  4 10:00:00 fw1 ddos: SYN flood attack detected on 198.51.100.10, traffic clean started", []string{"ddos_flood"}, nil, nil},
		{"<187>Dec  4 10:00:00 fw1 nat: session table limit exceeded, dropping new flow", []string{"fw_session_full"}, nil, nil},
		{"<186>Dec  4 10:00:00 sw1 irf: stack split detected, member 2 offline", []string{"stack_split"}, nil, nil},
		{"<188>Dec  4 10:00:00 sw1 ifnet: GigabitEthernet1/0/2 CRC error rate exceeded threshold", []string{"port_crc_error"}, nil, nil},
	}
	for _, c := range cases {
		m := Parse(c.line, "10.0.0.1", now)
		for _, w := range c.want {
			if !m.HasEvent(w) {
				t.Errorf("must contain %s: %s\n  got %v  fields=%v", w, c.line, m.Events, m.Fields)
			}
		}
		for _, w := range c.notWant {
			if m.HasEvent(w) {
				t.Errorf("must not contain %s: %s\n  got %v", w, c.line, m.Events)
			}
		}
		for k, v := range c.fields {
			if m.Fields[k] != v {
				t.Errorf("%s field %s=%q, want %q", strings.SplitN(c.line, ": ", 2)[0], k, m.Fields[k], v)
			}
		}
	}
	// all event IDs unique, and every event has a group
	seen := map[string]bool{}
	groups := map[string]bool{}
	for _, g := range EventGroups {
		groups[g] = true
	}
	for _, e := range Catalog {
		if seen[e.ID] || !groups[e.Group] {
			t.Errorf("event %s duplicated or group %q does not exist", e.ID, e.Group)
		}
		seen[e.ID] = true
	}
}

// A log containing only one generic word must not count as an event: these are false positives seen in external testing.
func TestNoFalseEventsFromGenericWords(t *testing.T) {
	for _, l := range []string{
		"<190>Dec  4 10:00:00 web1 user clicked deny on the cookie consent banner",
		"<190>Dec  4 10:00:00 web1 no timeout occurred",
		"<190>Dec  4 10:00:00 web1 request timed out after 30s",
	} {
		if m := Parse(l, "10.0.0.1", time.Now()); len(m.Events) != 0 {
			t.Errorf("%q must not hit an event, got %v", l, m.Events)
		}
	}
}

// Login-failure source and username must be extracted correctly: the daily report ranks by them, and a wrong extraction (e.g. vsftpd "Client", dovecot "<bob>") pollutes the ranking.
func TestAuthFieldsOfServiceLogs(t *testing.T) {
	for _, c := range []struct{ line, ip, user string }{
		{`<38>Dec  4 10:00:00 ftp1 vsftpd: [pid 1234] [bob] FAIL LOGIN: Client "192.0.2.10"`, "192.0.2.10", "bob"},
		{`<38>Dec  4 10:00:00 mail1 dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<bob>, method=PLAIN, rip=192.0.2.10, lip=192.0.2.1, TLS`, "192.0.2.10", "bob"},
		{`<3>Dec  4 10:00:00 web1 nginx: 2026/12/04 10:00:00 [error] 123#0: *1 user "admin": password mismatch, client: 192.0.2.10, server: example.com`, "192.0.2.10", "admin"},
		{`<38>Dec  4 10:00:00 web1 sshd[9]: error: maximum authentication attempts exceeded for invalid user admin from 192.0.2.10 port 22 ssh2 [preauth]`, "192.0.2.10", "admin"},
	} {
		m := Parse(c.line, "10.0.0.1", time.Now())
		if m.Fields["src_ip"] != c.ip || m.Fields["user"] != c.user {
			t.Errorf("src_ip=%q user=%q, want %q / %q\n  %s", m.Fields["src_ip"], m.Fields["user"], c.ip, c.user, c.line)
		}
	}
}
