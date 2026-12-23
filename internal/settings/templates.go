package settings

import (
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

// Template is one item in the rules page's common-rules list: a ready-made rule plus a plain-language description and a real-format sample log line.
// Tests replay each sample log line, guaranteeing that adding it really can fire.
// Summary is generated automatically from the rule structure (rules.Summary) and always matches the actual logic; Tuning is hand-written tuning guidance.
type Template struct {
	Vendor    string     `json:"vendor,omitempty"` // Only vendor-specific templates have this
	Group     string     `json:"group"`
	Desc      string     `json:"desc"`       // What it catches
	Summary   string     `json:"summary"`    // Plain-language version of the rule logic, auto-generated
	Tuning    string     `json:"tuning"`     // Why the threshold is set this way, and how to tune false positives/negatives
	DefaultOn bool       `json:"default_on"` // Enabled by default on fresh installs
	Sample    string     `json:"sample"`
	Source    string     `json:"source,omitempty"` // Link to the public source the sample is based on
	Rule      rules.Rule `json:"rule"`
}

// templateInfo attaches group, description, and sample (real multi-vendor formats) to built-in rules by rule name.
var templateInfo = map[string][3]string{
	"Device restart": {"Device", "The device restarted, including manual reload and unexpected restarts.", `<189>Dec 10 10:00:00 sw1 123: %SYS-5-RELOAD: Reload requested by admin.`},
	"Port down":      {"Port", "A port link went down; administrative shutdown is excluded.", `<189>Dec 10 10:00:00 sw1 %%01IFNET/4/LINK_STATE(l)[12]:The line protocol on the interface GigabitEthernet0/0/1 has entered the DOWN state.`},
	"Port flapping (4 or more up/down in 10 minutes)":                        {"Port", "A port goes up and down repeatedly, commonly caused by a bad cable or optical module contact.", `<189>Dec 10 10:00:00 sw1 123: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down`},
	"Port error-disabled (err-disable)":                                      {"Port", "The switch disabled a port automatically because of loop protection, port security or a similar mechanism.", `<187>Dec 10 10:00:00 sw1 123: %PM-4-ERR_DISABLE: bpduguard error detected on Gi1/0/5, putting Gi1/0/5 in err-disable state`},
	"Optical module fault":                                                   {"Port", "Optical module power is too low, the module is incompatible or it was removed.", `<187>Dec 10 10:00:00 sw1 123: %TRANSCEIVER-3-NOT_COMPATIBLE: Transceiver module in Gi1/0/1 is not compatible`},
	"BGP neighbor down":                                                      {"Routing", "A BGP neighbor was lost, which usually indicates a problem at the peer or on the link.", `<189>Dec 10 10:00:00 r1 123: %BGP-5-ADJCHANGE: neighbor 10.0.0.2 Down BGP Notification sent`},
	"OSPF / IS-IS neighbor down":                                             {"Routing", "An interior routing neighbor was lost; some subnets may be unreachable.", `<189>Dec 10 10:00:00 r1 %%01OSPF/3/NBR_CHG_DOWN(l):Neighbor changed from Full to Down. (ProcessId=1, NeighborAddress=10.1.1.2)`},
	"BFD / LDP / VPN tunnel down":                                            {"Routing", "A BFD session, MPLS session or IPsec tunnel is down.", `<189>Dec 10 10:00:00 r1 %BFD-5-SESSION: BFD session to neighbor 10.0.0.2 on interface Gi0/1 has gone down`},
	"Loop / MAC flapping / broadcast storm":                                  {"Layer 2", "A loop appeared in the network, which usually degrades the whole layer 2 domain.", `<188>Dec 10 10:00:00 sw1 123: %C4K_EBM-4-HOSTFLAPPING: Host 0000.1111.2222 in vlan 10 is flapping between port Gi1/0/1 and port Gi1/0/2`},
	"Active/standby switchover":                                              {"Device", "A VRRP, HSRP, stack or firewall active/standby switchover occurred.", `<188>Dec 10 10:00:00 sw1 %%01VRRP/4/STATEWARNING: Virtual Router state BACKUP changed to MASTER`},
	"Frequent spanning tree changes (5 or more in 10 minutes)":               {"Layer 2", "The spanning tree topology changes repeatedly; the network may be unstable.", `<188>Dec 10 10:00:00 sw1 %%01MSTP/4/TC_RECEIVE: topology change`},
	"IP address conflict":                                                    {"Layer 2", "Two devices use the same IP address.", `<188>Dec 10 10:00:00 sw1 123: %IP-4-DUPADDR: Duplicate address 10.1.1.5 on Vlan10, sourced by 0000.1111.2222`},
	"Forwarding table full (ARP / MAC / route / TCAM)":                       {"Device", "Hardware table entries (ARP / MAC / FIB / TCAM) are exhausted and new forwarding entries cannot be created.", `<188>Dec 10 10:00:00 sw1 123: %FDB-3-FULL: MAC address table is full`},
	"Power / fan / temperature / UPS fault":                                  {"Device", "A power, fan, temperature or UPS fault, the first sign of a problem in the equipment room.", `<186>Dec 10 10:00:00 sw1 %%01DEVM/1/hwFanFail: Fan 2 failed`},
	"High CPU or memory usage":                                               {"Device", "The device is short of CPU or memory.", `<187>Dec 10 10:00:00 sw1 123: %SYS-3-CPUHOG: Task is running for (2000)msecs`},
	"Configuration changed":                                                  {"Security", "Someone changed the device configuration; recorded for later tracing.", `<189>Dec 10 10:00:00 sw1 123: %SYS-5-CONFIG_I: Configured from console by admin on vty0 (10.1.1.1)`},
	"Emergency or alert severity log":                                        {"Device", "The device reported a log at its highest severity.", `<184>Dec 10 10:00:00 sw1 123: %SYS-0-TEST: system emergency`},
	"Error log flood (100 or more in 5 minutes)":                             {"Device", "A device suddenly reports a large number of errors.", `<187>Dec 10 10:00:00 sw1 123: %SYS-3-TEST: something is wrong`},
	"Login brute force (5 or more failures from one source in 5 minutes)":    {"Security", "Many login failures from one source IP in a short time, possibly brute force or password spraying. Tick to enable.", `<86>Dec 10 10:00:00 srv sshd[99]: Failed password for invalid user bob from 203.0.113.5 port 22 ssh2`},
	"Login failure flood (20 or more failures from one source in 5 minutes)": {"Security", "A very high number of login failures from one source IP, usually an automated attack.", `<86>Dec 10 10:00:00 srv sshd[99]: Failed password for root from 203.0.113.5 port 22 ssh2`},
	"Successful device login":                                                {"Security", "Someone logged in to a device; suitable for strictly managed environments.", `<189>Dec 10 10:00:00 sw1 %%01SHELL/5/LOGIN(s):The user succeeded in logging in to VTY0.`},
}

// vendorTemplates are vendor-specific rules: the event library recognises generically by object + state; vendor-specific logs it cannot catch are matched here by keyword.
// Only messages whose original text can be found in vendor documentation or real vendor-community logs are included, each with a source link; anything without a source text is excluded.
// They are not enabled by default on fresh installs; users pick which to add.
func vendorTemplates() []Template {
	w := func(vendor, group, desc, sample, source string, r rules.Rule) Template {
		r.Enabled = true
		return Template{Vendor: vendor, Group: group, Desc: desc, Sample: sample, Source: source, Rule: r}
	}
	return []Template{
		// ---------- Switches / routers: Cisco ----------
		w("Cisco", "Security", "Someone is acting as a DHCP server on an untrusted port, often an unauthorized router.",
			`<189>Dec 10 10:00:00 sw1 123: %DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT: DHCP_SNOOPING drop message on untrusted port, message type: DHCPOFFER, MAC sourceaddress is 0000.1111.2222`,
			"https://www.cisco.com/c/en/us/support/docs/ip/dynamic-host-configuration-protocol-dhcp-dhcpv6/217055-operate-and-troubleshoot-dhcp-snooping.html",
			rules.Rule{Severity: "warning", Name: "Cisco: rogue DHCP server (DHCP snooping)", Match: `(?i)dhcp_snooping_untrusted_port|dhcp_snooping drop message on untrusted port`, Cooldown: d(30 * time.Minute)}),
		w("Cisco", "Security", "Dynamic ARP inspection dropped invalid ARP packets; possible ARP spoofing. It also occurs right after DAI is enabled, before the binding table is built.",
			`<188>Dec 10 10:00:00 sw1 123: %SW_DAI-4-DHCP_SNOOPING_DENY: 1 Invalid ARPs (Req) on Gi1/0/5, vlan 10.([0000.1111.2222/10.0.0.5/0000.0000.0000/10.0.0.1/10:00:00 UTC Thu Dec 10 2026])`,
			"https://community.cisco.com/t5/networking-documents/the-quot-sw-dai-4-dhcp-snooping-deny-quot-error-message-is/ta-p/3132652",
			rules.Rule{Severity: "warning", Name: "Cisco: invalid ARP dropped (dynamic ARP inspection)", Match: `(?i)invalid arps|sw_dai-\d-(dhcp_snooping_deny|invalid_arp|acl_deny)`, Cooldown: d(30 * time.Minute)}),
		w("Cisco", "Layer 2", "The native VLAN differs between the two switches. It is often only a CDP notice with no traffic impact, so the default severity is Info.",
			`<188>Dec 10 10:00:00 sw1 123: %CDP-4-NATIVE_VLAN_MISMATCH: Native VLAN mismatch discovered on GigabitEthernet1/0/1 (1), with sw2 GigabitEthernet0/1 (10).`,
			"https://community.cisco.com/t5/switching/native-vlan-mismatch/td-p/1151362",
			rules.Rule{Severity: "info", Name: "Cisco: native VLAN mismatch", Match: `(?i)native[_ ]vlan[_ ]mismatch`, Cooldown: d(time.Hour)}),
		w("Cisco", "Layer 2", "Root Guard received a superior root bridge and blocked the port: an unexpected switch is attached below, or the root bridge moved.",
			`<186>Dec 10 10:00:00 sw1 123: %SPANTREE-2-ROOTGUARD_BLOCK: Root guard blocking port GigabitEthernet1/0/1 on VLAN0010.`,
			"https://community.cisco.com/t5/networking-documents/stp-error-message-received-spantree-2-rootguard-block-root-guard/ta-p/3110026",
			rules.Rule{Severity: "warning", Name: "Cisco: Root Guard blocking (possible unauthorized switch)", Match: `(?i)rootguard_?block|root guard blocking`, Cooldown: d(30 * time.Minute)}),
		w("Cisco", "Layer 2", "Loop Guard blocked a port that stopped receiving BPDUs, often a unidirectional link or an intermediate device that does not forward BPDUs; it clears when BPDUs return.",
			`<186>Dec 10 10:00:00 sw1 123: %SPANTREE-2-LOOPGUARD_BLOCK: Loop guard blocking port FastEthernet0/24 on VLAN0050.`,
			"https://www.cisco.com/c/en/us/support/docs/lan-switching/spanning-tree-protocol/10596-84.html",
			rules.Rule{Severity: "warning", Name: "Cisco: Loop Guard blocking (possible unidirectional link)", Match: `(?i)loopguard_?block|loop guard blocking`, Cooldown: d(30 * time.Minute)}),
		w("Cisco", "Routing", "An EIGRP neighbor was lost (hold time expired, interface down or retransmission limit).",
			`<189>Dec 10 10:00:00 r1 123: %DUAL-5-NBRCHANGE: EIGRP-IPv4 100: Neighbor 10.0.0.2 (GigabitEthernet0/1) is down: holding time expired`,
			"https://www.cisco.com/c/en/us/support/docs/ip/enhanced-interior-gateway-routing-protocol-eigrp/118974-technote-eigrp-00.html",
			rules.Rule{Severity: "critical", Name: "Cisco: EIGRP neighbor down", Match: `(?i)dual-\d-nbrchange.*is down|eigrp.*neighbor.*is down`}),

		// ---------- Switches / routers: Huawei ----------
		w("Huawei", "Port", "A member of a Huawei LACP link aggregation went down (physical failure, or the peer received no LACPDU).",
			`<189>Dec 10 10:00:00 ce6850 %%01LACP/4/LACP_STATE_DOWN(l): CID=0x804804, PortName=40GE1/0/3; The LACP state is down.`,
			"https://ijcai.org/proceedings/2019/0658.pdf",
			rules.Rule{Severity: "warning", Name: "Huawei: LACP aggregation member down", Match: `(?i)lacp_state_down`, Cooldown: d(10 * time.Minute)}),

		// ---------- Switches / routers: H3C ----------
		w("H3C", "Stacking", "An IRF stack link is down (all physical ports of the IRF port are down); in severe cases the stack splits into two independent devices.",
			`<187>Dec 10 10:00:00 H3C %%10STM/3/STM_LINK_DOWN: IRF port 2 went down.`,
			"https://zhiliao.h3c.com/questions/dispcont/196902",
			rules.Rule{Severity: "critical", Name: "H3C: IRF stack link down", Match: `(?i)stm_link_(status_)?down|irf port \d+ (went down|is down)`, Cooldown: d(10 * time.Minute)}),
		w("H3C", "Port", "A member port of an aggregation group became unselected (physically down or inconsistent configuration) and no longer forwards traffic.",
			`<189>Dec 10 10:00:00 sw1 %%10LAGG/6/LAGG_INACTIVE_PHYSTATE: Member port GigabitEthernet1/0/1 of aggregation group BAGG1 changed to the inactive state, because the physical state of the port is down.`,
			"https://zhiliao.h3c.com/questions/dispcont/196902",
			rules.Rule{Severity: "warning", Name: "H3C: aggregation member port inactive", Match: `(?i)lagg_inactive_\w+`, GroupFields: []string{"interface"}, Cooldown: d(10 * time.Minute)}),
		w("H3C", "Routing", "A BFD session changed from UP to DOWN, usually a link failure or an unresponsive peer.",
			`<189>Dec 10 10:00:00 sw1 %%10BFD/5/BFD_CHANGE_FSM: Sess[10.0.0.1/10.0.0.2,LD/RD:1/2,Interface:Vlan10,SessType:Ctrl,LinkType:INET], Ver:Ver1, Sta: UP->DOWN, Diag: 1 (Control Detection Time Expired)`,
			"https://www.h3c.com/en/d_202207/1649259_294551_0.htm",
			rules.Rule{Severity: "critical", Name: "H3C: BFD session UP to DOWN", Match: `(?i)bfd_change_fsm.*up ?-+> ?down`}),

		// ---------- Switches / routers: Ruijie ----------
		w("Ruijie", "Stacking", "The Ruijie VSU stack topology reconverged, usually after a member switchover or a stack link change.",
			`<189>Dec 10 10:00:00 rg-sw1 %VSU-5-RRP_TOPO_RECVG: Topology re-converged.`,
			"https://community.ruijienetworks.com/forum.php?mod=viewthread&tid=1501",
			rules.Rule{Severity: "warning", Name: "Ruijie: VSU stack topology reconvergence", Match: `(?i)%vsu-\d-rrp_topo_recvg`, Cooldown: d(10 * time.Minute)}),

		// ---------- Switches / routers: Arista EOS ----------
		w("Arista", "Layer 2", "The hardware MAC address table of an Arista switch is exhausted and no more dynamic host MAC entries can be written.",
			`<187>Dec 10 10:00:00 eos1 %ETH---MACADDRBANKFULL: Unable to program learned dynamic host table entry for MAC address 001c.7300.0001 in VLAN 10 due to hardware resource exhaustion.`,
			"https://www.arista.com/jp/um-eos/eos-system-event-logging",
			rules.Rule{Severity: "critical", Name: "Arista: MAC table hardware resources exhausted", Match: `(?i)macaddrbankfull`, Cooldown: d(30 * time.Minute)}),

		// ---------- Switches / routers: Juniper Junos ----------
		w("Juniper", "Routing", "An MPLS LSP changed from up to down (reported by the ingress router).",
			`<189>Dec 10 10:00:00 mx1 rpd[2299]: RPD_MPLS_LSP_DOWN: MPLS LSP sheep1 down on`,
			"https://www.juniper.net/documentation/us/en/software/junos/mpls/topics/concept/mpls-configuring-system-log-messages-and-snmp-traps-for-lsps.html",
			rules.Rule{Severity: "critical", Name: "Juniper: MPLS LSP down", Match: `(?i)rpd_mpls_lsp_down`}),
		w("Juniper", "Device", "A chassis component (such as a switch fabric board, SIB) went offline.",
			`<188>Dec 10 10:00:00 mx1 chassisd[1000]: CHASSISD_FRU_OFFLINE_NOTICE: Taking SIB 0 offline: Reconnect`,
			"https://www3-realm.cisco.com/en/US/docs/net_mgmt/active_network_abstraction/3.7.2/third_party/guide/chapSyslogs.html",
			rules.Rule{Severity: "critical", Name: "Juniper: component offline (FRU offline)", Match: `(?i)chassisd_fru_offline_notice`, Cooldown: d(30 * time.Minute)}),
		w("Juniper", "Routing", "An LDP neighbor or session is down; MPLS services may be interrupted.",
			`<189>Dec 10 10:00:00 mx1 rpd[2299]: RPD_LDP_NBRDOWN: LDP neighbor 10.0.0.2 (lo0.0) is down`,
			"https://seclists.org/nanog/2016/Apr/422",
			rules.Rule{Severity: "critical", Name: "Juniper: LDP neighbor or session down", Match: `(?i)rpd_ldp_(nbrdown|sessiondown)`}),

		// ---------- Routers: MikroTik RouterOS ----------
		w("MikroTik", "Security", "Certificate verification failed on a RouterOS TLS remote logging or management connection.",
			`<27>Dec 10 10:00:00 MikroTik ssld,error ssl: name verification failed for: "10.0.0.10"`,
			"https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/log/",
			rules.Rule{Severity: "warning", Name: "MikroTik: TLS certificate verification failure", Match: `(?i)ssld,error.*verification failed`, Cooldown: d(30 * time.Minute)}),

		// ---------- Load balancing / application delivery (ADC): F5 BIG-IP & A10 ----------
		w("F5 BIG-IP", "Security gateways / VPN / load balancing", "An F5 BIG-IP pool member failed its health check and went offline (01070638); traffic is no longer sent to it.",
			`<189>Dec 10 10:00:00 bigip1 notice mcpd[5418]: 01070638:5: Pool /Common/MyPool member /Common/pool_member_1:80 monitor status down.`,
			"https://my.f5.com/manage/s/article/K54205050",
			rules.Rule{Severity: "critical", Name: "F5 BIG-IP: pool member down", Match: `(?i)01070638:\d+:.*monitor status down`, Cooldown: d(10 * time.Minute)}),
		w("A10 load balancing", "Security gateways / VPN / load balancing", "An A10 SLB real server or service group member failed health checks and went offline; traffic moves to the remaining nodes.",
			`<188>Dec 10 10:00:00 a10-lb1 a10logd: [SLB] Server 10.1.2.3 port 80 is down, health check fail`,
			"https://documentation.a10networks.com/ACOS-Docs/axapi/602/slb_virtual_server.html",
			rules.Rule{Severity: "critical", Name: "A10: SLB backend node down", Events: []string{"a10_slb_down"}, Cooldown: d(10 * time.Minute)}),
		w("A10 load balancing", "Security gateways / VPN / load balancing", "All backends of an A10 virtual service (VIP) are unavailable or marked unreachable; the service is interrupted.",
			`<187>Dec 10 10:00:00 a10-lb1 a10logd: [SLB] Virtual server vip-web is unavailable`,
			"https://documentation.a10networks.com/ACOS-Docs/axapi/602/slb_virtual_server.html",
			rules.Rule{Severity: "critical", Name: "A10: virtual service (VIP) unavailable", Events: []string{"a10_vip_down"}, Cooldown: d(5 * time.Minute)}),

		// ---------- Firewalls / NGFW: Fortinet FortiGate & Cisco ASA ----------
		w("Fortinet", "Security gateways / VPN / load balancing", "FortiGate memory usage passed the red threshold and entered conserve mode; some proxy and inspection functions are limited or bypassed.",
			`<186>Dec 10 10:00:00 fgt1 date=2026-12-10 time=10:00:00 logid="0100022011" type="event" subtype="system" level="critical" vd="root" logdesc="Memory conserve mode entered" msg="Kernel enters memory conserve mode"`,
			"https://docs.fortinet.com/document/fortigate/6.2.0/cookbook/194558/conserve-mode",
			rules.Rule{Severity: "critical", Name: "FortiGate: memory conserve mode", Match: `(?i)logid="0100022011"|memory conserve mode entered`, Cooldown: d(15 * time.Minute)}),
		w("Fortinet", "Security gateways / VPN / load balancing", "The FortiGate IPS engine matched an intrusion signature and blocked it.",
			`<185>Dec 10 10:00:00 fgt1 date=2026-12-10 time=10:00:00 logid="0419016384" type="utm" subtype="ips" eventtype="signature" severity="medium" action="reset" srcip=172.16.1.2 dstip=89.238.73.97`,
			"https://community.fortinet.com/fortigate-3/technical-tip-no-ips-logs-are-being-generated-179117",
			rules.Rule{Severity: "critical", Name: "FortiGate: IPS intrusion blocked", Match: `(?i)logid="0419016384"|type="utm"\s+subtype="ips"`, Cooldown: d(10 * time.Minute)}),
		w("Fortinet", "Security gateways / VPN / load balancing", "FortiGate SSL VPN user authentication failed (5 or more times in 5 minutes).",
			`<188>Dec 10 10:00:00 fgt1 date=2026-12-10 time=10:00:00 logid="0101039426" type="event" subtype="vpn" action="ssl-login-fail" user="bob" remip=203.0.113.10`,
			"https://docs.fortinet.com/document/fortianalyzer/8.0.3/administration-guide/778986/predefined-basic-alert-handlers",
			rules.Rule{Severity: "warning", Name: "FortiGate: SSL VPN login failure", Match: `(?i)logid="0101039426"|action="ssl-login-fail"`, Count: 5, Window: d(5 * time.Minute), Cooldown: d(30 * time.Minute)}),
		w("Cisco ASA", "Security gateways / VPN / load balancing", "Cisco ASA connections exceeded the interface or global limit (201011); new connections are refused.",
			`<187>Dec 10 10:00:00 asa1 %ASA-3-201011: Connection limit exceeded 5000/5000 for inbound packet from 10.0.0.5`,
			"https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/b_syslog/syslogs-sev-level.html",
			rules.Rule{Severity: "critical", Name: "Cisco ASA: connection limit exceeded (201011)", Match: `(?i)%asa-3-201011|connection limit exceeded`, Cooldown: d(15 * time.Minute)}),
		w("Cisco ASA", "Security gateways / VPN / load balancing", "Cisco ASA detected TCP SYN packets with duplicate sequence numbers (419002), common in SYN floods or asymmetric routing.",
			`<188>Dec 10 10:00:00 asa1 %ASA-4-419002: Received duplicate TCP SYN from outside:203.0.113.5/12345 to dmz:198.51.100.10/80 with different initial sequence number`,
			"https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/b_syslog/syslogs-sev-level.html",
			rules.Rule{Severity: "warning", Name: "Cisco ASA: abnormal duplicate TCP SYN (419002)", Match: `(?i)%asa-4-419002|received duplicate tcp syn`, Cooldown: d(10 * time.Minute)}),
		w("Cisco ASA", "Security gateways / VPN / load balancing", "Cisco ASA AnyConnect / SSL VPN tunnel setup failed (722046).",
			`<187>Dec 10 10:00:00 asa1 %ASA-3-722046: Group grp1 User alice IP 203.0.113.8 Session terminated: unable to establish tunnel`,
			"https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/b_syslog/syslogs-sev-level.html",
			rules.Rule{Severity: "warning", Name: "Cisco ASA: SSL VPN tunnel setup failure (722046)", Match: `(?i)%asa-3-722046|unable to establish tunnel`, Cooldown: d(15 * time.Minute)}),

		// ---------- IDS / IPS: Snort / Suricata and generic security events ----------
		w("Snort / IPS", "Security gateways / VPN / load balancing", "Snort or Suricata raised an intrusion alert of the highest priority (Priority 1).",
			`<186>Dec 10 10:00:00 snort1 [**] [1:1000001:0] "SERVER-OTHER Multiple products remote code execution" [**] [Classification: Attempted User Privilege Gain] [Priority: 1] 192.168.1.2:50284 -> 192.168.2.3:80`,
			"https://docs.snort.org/start/alert_logging",
			rules.Rule{Severity: "critical", Name: "Snort: high-priority intrusion alert (Priority 1)", Match: `(?i)\[classification:.*\]\s*\[priority:\s*1\]`, Cooldown: d(10 * time.Minute)}),

		// ---------- Generic network and security-gateway capabilities (cross-vendor) ----------
		w("SSL VPN", "Security gateways / VPN / load balancing", "SSL VPN concurrent sessions or licenses reached the limit; new users are refused.",
			`<188>Dec 10 10:00:00 vpn1 sslvpn: SSLVPN concurrent session limit reached (max 2000)`,
			"https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/b_syslog/syslogs-sev-level.html",
			rules.Rule{Severity: "warning", Name: "SSL VPN: session or license limit reached", Events: []string{"sslvpn_limit"}, Cooldown: d(30 * time.Minute)}),
		w("SSL VPN", "Security gateways / VPN / load balancing", "SSL VPN authentication failure, certificate error or rejected handshake (5 or more times in 5 minutes).",
			`<188>Dec 10 10:00:00 vpn1 sslvpn: user alice auth failed, invalid certificate`,
			"https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/b_syslog/syslogs-sev-level.html",
			rules.Rule{Severity: "warning", Name: "SSL VPN: authentication or handshake failure", Events: []string{"sslvpn_auth_fail"}, Count: 5, Window: d(5 * time.Minute), Cooldown: d(30 * time.Minute)}),
		w("IDS / IPS", "Security gateways / VPN / load balancing", "IDS / IPS / WAF detected exploitation, SQL injection or a severe attack and blocked it.",
			`<186>Dec 10 10:00:00 ids1 ips: High severity SQL injection attack detected and blocked from 203.0.113.9`,
			"https://docs.snort.org/start/alert_logging",
			rules.Rule{Severity: "critical", Name: "IDS / IPS: severe intrusion or attack blocked", Events: []string{"ids_attack"}, Cooldown: d(10 * time.Minute)}),
		w("Firewall / anti-DDoS", "Security gateways / VPN / load balancing", "A SYN/UDP/HTTP flood was detected, or blackhole or scrubbing was triggered.",
			`<186>Dec 10 10:00:00 fw1 ddos: SYN flood attack detected on 198.51.100.10, traffic clean started`,
			"https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/b_syslog/syslogs-sev-level.html",
			rules.Rule{Severity: "critical", Name: "Firewall / anti-DDoS: DDoS flood and mitigation", Events: []string{"ddos_flood"}, Cooldown: d(5 * time.Minute)}),
		w("Firewall / NAT", "Security gateways / VPN / load balancing", "The firewall session table or NAT address pool is exhausted and new connections are being dropped.",
			`<187>Dec 10 10:00:00 fw1 nat: session table limit exceeded, dropping new flow`,
			"https://kb.hillstonenet.com/en/wp-content/uploads/2019/06/StoneOS_Log_Messages_Reference_Guide_5.5R7-2.pdf",
			rules.Rule{Severity: "critical", Name: "Firewall / NAT: session table exceeded", Events: []string{"fw_session_full"}, Cooldown: d(15 * time.Minute)}),
		w("Switches (generic)", "Stacking", "A device stack (Stack / IRF / VSS / MLAG) split, or a member went offline.",
			`<186>Dec 10 10:00:00 sw1 stack: stack split detected, member 2 offline`,
			"https://zhiliao.h3c.com/questions/dispcont/196902",
			rules.Rule{Severity: "critical", Name: "Stack / MLAG member offline or split", Events: []string{"stack_split"}, Cooldown: d(10 * time.Minute)}),
		w("Switches (generic)", "Port", "Many CRC / FCS errors on a physical port, commonly caused by excessive optical attenuation or a faulty patch cord.",
			`<188>Dec 10 10:00:00 sw1 ifnet: GigabitEthernet1/0/2 CRC error rate exceeded threshold`,
			"https://www.arista.com/jp/um-eos/eos-system-event-logging",
			rules.Rule{Severity: "warning", Name: "Port frame / CRC errors", Events: []string{"port_crc_error"}, GroupFields: []string{"interface"}, Cooldown: d(30 * time.Minute)}),
	}
}

// tuningInfo attaches tuning guidance to templates by rule name: why the threshold/window is set this way, when to enable it, and what to adjust for false positives/negatives.
var tuningInfo = map[string]string{
	"Device restart": "On by default for new installations. A restart is significant, so one occurrence alerts; the 30-minute silence absorbs the burst of logs during the restart. For planned restarts create a maintenance window rather than disabling this rule.",
	"Port down":      "On by default for new installations. Counted per port with a 10-minute silence: a port that keeps dropping alerts once, and different ports are independent. If access ports are plugged and unplugged often, lengthen the silence or add a field condition excluding their descriptions.",
	"Port flapping (4 or more up/down in 10 minutes)":                        "Off by default; complements \"Port down\": that rule reports single events, this one catches repeated flapping. Four times in 10 minutes is an empirical value: raise to 6 for false positives, lower to 3 for misses. With it on, the silence of \"Port down\" can be lengthened to reduce repeats.",
	"Port error-disabled (err-disable)":                                      "Off by default. An error-disabled port does not recover by itself and needs action on the first occurrence, so there is no threshold. After enabling, confirm the recovery procedure (manual shut / no shut), otherwise the alert stays open.",
	"Optical module fault":                                                   "Off by default. Recommended for networks with optical modules; the 30-minute silence prevents repeats from one module. False positives usually come from incompatible third-party modules: replace the module or add an exclusion rather than changing the threshold.",
	"BGP neighbor down":                                                      "On by default for new installations. Neighbor loss directly affects routing, so one occurrence alerts with no silence; recovery relies on the device's own up log. Create a maintenance window before maintenance.",
	"OSPF / IS-IS neighbor down":                                             "On by default for new installations. Both events share one rule and either loss alerts. No change is needed if only one protocol runs, since the other never matches.",
	"BFD / LDP / VPN tunnel down":                                            "Off by default. Enable where tunnels or leased lines are used, even if only one type runs, as unmatched events add no noise. If frequent tunnel renegotiation causes false positives, add a 10-minute silence.",
	"Loop / MAC flapping / broadcast storm":                                  "On by default for new installations. A loop can bring down layer 2 within minutes, so the silence is only 5 minutes to repeat the alert while it persists. Check the most recently connected cable first.",
	"Active/standby switchover":                                              "Off by default. Enable with VRRP, stacking or firewall HA; a switchover is not necessarily a fault but is always worth knowing. Use a maintenance window for planned switchovers.",
	"Frequent spanning tree changes (5 or more in 10 minutes)":               "Off by default. A single topology change is normal; five in 10 minutes indicates instability. Raise to 10 for false positives. Enabled together with \"Loop\", it distinguishes a loop from plain flapping.",
	"IP address conflict":                                                    "Off by default. One conflict alerts, with a 30-minute silence. In DHCP environments false positives are usually unreleased expired leases: check the address pool rather than disabling the rule.",
	"Forwarding table full (ARP / MAC / route / TCAM)":                       "Off by default. A full table is a chronic condition; plan capacity at the first alert. The 30-minute silence prevents flooding; repeats mean it has not been handled, so do not solve it by lengthening the silence.",
	"Power / fan / temperature / UPS fault":                                  "On by default for new installations. Four events in one rule, the first sign of equipment room trouble. For temperature false positives check the air conditioning and sensor position rather than disabling the rule, since power and fan events are included.",
	"High CPU or memory usage":                                               "Off by default. High CPU in device logs is mostly a transient spike and has the highest false positive rate; run it in shadow mode for a week before deciding. If enabled, set the silence to 1 hour.",
	"Configuration changed":                                                  "Off by default, severity Info. Keeps an audit trail of who changed configuration and when. Where changes are frequent, set it to shadow mode to record without notifying.",
	"Emergency or alert severity log":                                        "On by default for new installations. The device reports its highest severity, so there is no reason not to report it. False positives are rare and indicate a misconfigured log level on the device.",
	"Error log flood (100 or more in 5 minutes)":                             "Off by default. Catches unknown faults where a device suddenly reports many errors. 100 in 5 minutes is a starting point: use 300 for devices with many errors, 30 for quiet ones. Run a backtest on history before deciding.",
	"Login brute force (5 or more failures from one source in 5 minutes)":    "Off by default. Grouped by source IP; 5 in 5 minutes catches slow probing. If your own staff mistype passwords, raise to 10; keep 5 for internet-facing devices. It cannot distinguish password spraying from brute force and reports both.",
	"Login failure flood (20 or more failures from one source in 5 minutes)": "Off by default, severity Critical. Use with or instead of the previous rule: this one catches the volume of automated attacks, the previous one slow probing. With both on, one attack raises two alerts.",
	"Successful device login":                                                "Off by default, severity Info. Enable only where few people log in under strict management, otherwise it floods. Grouped by user name with no silence; add a silence before changing events.",
	"Cisco: rogue DHCP server (DHCP snooping)":                               "Appears only with DHCP snooping enabled. Unauthorized routers are a common cause; check the port. The 30-minute silence prevents one device from flooding.",
	"Cisco: invalid ARP dropped (dynamic ARP inspection)":                    "Appears only with DAI enabled. Right after enabling, before the binding table is built, it raises false positives: run in shadow mode for a few days. If it persists, check for ARP spoofing.",
	"Cisco: native VLAN mismatch":                                            "Severity Info: often only a CDP notice with no traffic impact. Act only if the two ends really differ; the 1-hour silence prevents repeats.",
	"Cisco: Root Guard blocking (possible unauthorized switch)":              "Root Guard blocking means an unexpected switch is attached or the root bridge changed. Investigate every occurrence rather than suppressing it with silence.",
	"H3C: IRF stack link down":                                               "Severity Critical: a stack split can produce two active units. One occurrence alerts. Create a maintenance window before planned maintenance.",
	"Cisco: Loop Guard blocking (possible unidirectional link)":              "Clears automatically when BPDUs return. Repeats indicate a unidirectional link or an intermediate device dropping BPDUs: check the fiber and intermediate devices.",
	"Cisco: EIGRP neighbor down":                                             "Enable only if EIGRP runs. Hold time expiry usually means a busy link or peer; check port events at the same time.",
	"H3C: aggregation member port inactive":                                  "Counted per port: the group still forwards with one member fewer, but bandwidth and redundancy drop. Fix configuration mismatches rather than disabling the rule.",
	"H3C: BFD session UP to DOWN":                                            "BFD loss is often the first sign of a link failure, ahead of routing neighbor loss. False positives usually come from very short detection timers; adjust BFD on the device first.",
	"Juniper: MPLS LSP down":                                                 "Reported by the ingress router. If frequent LSP re-establishment causes false positives, add a 10-minute silence and check RSVP and links.",
	"Juniper: component offline (FRU offline)":                               "A component going offline may be manual or a fault. Use a maintenance window for planned work rather than disabling the rule.",
	"A10: SLB backend node down":                                             "Alerts when a single real server fails its health check, with a 10-minute silence against flapping. During a staged rollout, create a maintenance window first.",
	"A10: virtual service (VIP) unavailable":                                 "An unavailable VIP means the whole service group is interrupted, so the severity is Critical; enable together with the backend node rule.",
	"SSL VPN: session or license limit reached":                              "Exhausted licenses or concurrency directly affect remote access; expand in advance or clear stale sessions.",
	"SSL VPN: authentication or handshake failure":                           "Triggers at 5 or more failures in 5 minutes, filtering occasional mistyping; raise to 10 under heavy internet password scanning.",
	"IDS / IPS: severe intrusion or attack blocked":                          "For severe attacks and blocking events, with a 10-minute silence to stop one scanning source from flooding.",
	"Firewall / anti-DDoS: DDoS flood and mitigation":                        "Flood alerts and scrubbing triggers need immediate action; a 5-minute silence allows continued tracking.",
	"Firewall / NAT: session table exceeded":                                 "A full session table makes new connections fail; check for connection leaks or adjust the aging time.",
	"Stack / MLAG member offline or split":                                   "A stack split or offline member can cause dual-active conflicts and black holes; one occurrence alerts, with a 10-minute silence. Create a maintenance window before planned cutovers.",
	"Port frame / CRC errors":                                                "Grouped by port with a 30-minute silence; check the module's optical power and the cleanliness of the fiber first.",
	"Juniper: LDP neighbor or session down":                                  "LDP loss affects MPLS services. Check interface and IGP events at the same time to separate link faults from LDP itself.",
	"Huawei: LACP aggregation member down":                                   "A member down reduces uplink bandwidth or removes redundancy; check optical module and physical link logs for the same time.",
	"Ruijie: VSU stack topology reconvergence":                               "VSU reconvergence means a stack link or member role changed; create a maintenance window for planned cutovers.",
	"Arista: MAC table hardware resources exhausted":                         "A full MAC table floods traffic to newly connected hosts; check for MAC flapping or loops, or adjust the table size.",
	"MikroTik: TLS certificate verification failure":                         "Certificate verification failure prevents encrypted log delivery; check the CA certificate and host name.",
	"F5 BIG-IP: pool member down":                                            "Alerts when a single pool member fails its health check, with a 10-minute silence against flapping; use a maintenance window during staged rollouts.",
	"FortiGate: memory conserve mode":                                        "Conserve mode limits proxying and inspection and may drop packets; check the session count and memory leaks immediately.",
	"FortiGate: IPS intrusion blocked":                                       "Targets severe or blocking IPS alerts by default, with a 10-minute silence against flooding from one scanner.",
	"FortiGate: SSL VPN login failure":                                       "Triggers at 5 or more failures in 5 minutes, filtering occasional mistyping; raise the threshold under heavy internet brute force.",
	"Cisco ASA: connection limit exceeded (201011)":                          "Reaching the connection limit refuses new connections; check for connection leaks or adjust the interface concurrency limit.",
	"Cisco ASA: abnormal duplicate TCP SYN (419002)":                         "Common in SYN floods or asymmetric paths; judge against the firewall session rate whether it is an attack.",
	"Cisco ASA: SSL VPN tunnel setup failure (722046)":                       "A tunnel failing for one user is usually a client version, certificate or policy problem.",
	"Snort: high-priority intrusion alert (Priority 1)":                      "Priority 1 is the highest intrusion priority; a 10-minute silence prevents one source from flooding.",
}

// Templates returns the common-rule templates: the generic rules are DefaultRules (fresh-install defaults and the template library share one source), followed by vendor-specific rules.
func Templates() []Template {
	var out []Template
	for _, r := range DefaultRules() {
		info, ok := templateInfo[r.Name]
		if !ok {
			continue
		}
		out = append(out, Template{Group: info[0], Desc: info[1], Sample: info[2], Rule: r})
	}
	out = append(out, vendorTemplates()...)
	for i := range out {
		out[i].Summary = rules.Summary(out[i].Rule)
		out[i].Tuning = tuningInfo[out[i].Rule.Name]
		out[i].DefaultOn = out[i].Vendor == "" && out[i].Rule.Enabled
	}
	return out
}
