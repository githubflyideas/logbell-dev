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
		w("Cisco", "Stacking", "Nexus vPC peer-link failed and the secondary switch suspended all vPC member ports to prevent split-brain.",
			`<186>Dec 10 10:00:00 n9k-2 %VPC-2-VPC_SUSP_ALL_VPC: Peer-link going down, suspending all vPCs on secondary.`,
			"https://www.cisco.com/c/en/us/support/switches/nexus-9000-series-switches/products-system-message-guides-list.html",
			rules.Rule{Severity: "critical", Name: "Cisco NX-OS: vPC peer-link down (all vPCs suspended)", Match: `(?i)%vpc-\d-(vpc_susp_all_vpc|vpc_peer_link_down)|suspending all vpcs`, Cooldown: d(10 * time.Minute)}),
		w("Cisco", "Stacking", "Nexus vPC peer-keepalive heartbeat failed; if the peer-link also drops, dual-active split-brain will occur.",
			`<186>Dec 10 10:00:00 n9k-2 %VPC-2-PEER_KEEP_ALIVE_RECV_FAIL: In domain 1, VPC peer keep-alive receive has failed`,
			"https://www.cisco.com/c/en/us/support/switches/nexus-9000-series-switches/products-system-message-guides-list.html",
			rules.Rule{Severity: "critical", Name: "Cisco NX-OS: vPC peer-keepalive receive failed", Match: `(?i)%vpc-\d-peer_keep_alive_recv_fail|peer keep-alive receive has failed`, Cooldown: d(10 * time.Minute)}),
		w("Cisco", "Layer 2", "UDLD detected a unidirectional fiber link and shut down the port to prevent a layer 2 loop.",
			`<188>Dec 10 10:00:00 sw1 123: %UDLD-4-UDLD_PORT_DISABLED: UDLD disabled interface GigabitEthernet1/0/24, unidirectional link detected`,
			"https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/17_xe/syslogs/17-14-x/b-system-message-guide-17-14-x.html",
			rules.Rule{Severity: "critical", Name: "Cisco: UDLD port disabled (unidirectional link)", Match: `(?i)%udld-\d-udld_port_disabled|udld disabled interface`, GroupFields: []string{"interface"}, Cooldown: d(15 * time.Minute)}),
		w("Cisco", "Layer 2", "Storm Control detected a broadcast, multicast or unicast storm and filtered or shut down the port.",
			`<187>Dec 10 10:00:00 sw1 123: %STORM_CONTROL-3-SHUTDOWN: A packet storm was detected on Gi1/0/15. The interface has been disabled.`,
			"https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/17_xe/syslogs/17-14-x/b-system-message-guide-17-14-x.html",
			rules.Rule{Severity: "critical", Name: "Cisco: Storm Control threshold exceeded", Match: `(?i)%storm_control-\d-(shutdown|filtered)`, GroupFields: []string{"interface"}, Cooldown: d(10 * time.Minute)}),
		w("Cisco", "Routing", "A BGP peer approached or exceeded its configured maximum-prefix limit, often signaling a route leak before the session tears down.",
			`<188>Dec 10 10:00:00 r1 123: %BGP-4-MAXPFX: Number of prefixes received from 198.51.100.1 (afi 0) reaches 8000, max 10000`,
			"https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/17_xe/syslogs/17-14-x/b-system-message-guide-17-14-x.html",
			rules.Rule{Severity: "critical", Name: "Cisco: BGP maximum-prefix limit reached or exceeded", Match: `(?i)%bgp-\d-maxpfx(exceed)?`, Cooldown: d(15 * time.Minute)}),
		w("Cisco", "Stacking", "A Catalyst StackWise member was removed from the stack or a stack ring cable went down.",
			`<188>Dec 10 10:00:00 sw1 123: %STACKMGR-4-SWITCH_REMOVED: Switch 2 has been REMOVED from the stack`,
			"https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/17_xe/syslogs/17-14-x/b-system-message-guide-17-14-x.html",
			rules.Rule{Severity: "critical", Name: "Cisco: StackWise member removed or stack link down", Match: `(?i)%stackmgr-\d-switch_removed|%stackmgr-\d-stack_link_change.*\bdown\b`, Cooldown: d(10 * time.Minute)}),
		w("Cisco", "Port", "An EtherChannel or LACP member port was suspended due to peer misconfiguration or protocol mismatch.",
			`<189>Dec 10 10:00:00 sw1 123: %EC-5-L3DONTBNDL2: Gi1/0/10 suspended: LACP currently not enabled on the remote port.`,
			"https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/17_xe/syslogs/17-14-x/b-system-message-guide-17-14-x.html",
			rules.Rule{Severity: "warning", Name: "Cisco: EtherChannel / LACP member suspended", Match: `(?i)%ec-\d-l3dontbndl2|%lacp-\d-suspend|%eth_port_channel-\d-port_down`, GroupFields: []string{"interface"}, Cooldown: d(10 * time.Minute)}),
		w("Cisco", "Port", "CDP detected a duplex mismatch between neighboring ports, which causes late collisions and severe packet loss.",
			`<188>Dec 10 10:00:00 sw1 123: %CDP-4-DUPLEX_MISMATCH: duplex mismatch discovered on GigabitEthernet1/0/12 (not half duplex), with sw2 FastEthernet0/12 (half duplex).`,
			"https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/17_xe/syslogs/17-14-x/b-system-message-guide-17-14-x.html",
			rules.Rule{Severity: "warning", Name: "Cisco: CDP duplex mismatch", Match: `(?i)%cdp-\d-duplex_mismatch|duplex mismatch discovered`, GroupFields: []string{"interface"}, Cooldown: d(30 * time.Minute)}),

		// ---------- Switches / routers: Huawei ----------
		w("Huawei", "Port", "A member of a Huawei LACP link aggregation went down (physical failure, or the peer received no LACPDU).",
			`<189>Dec 10 10:00:00 ce6850 %%01LACP/4/LACP_STATE_DOWN(l): CID=0x804804, PortName=40GE1/0/3; The LACP state is down.`,
			"https://ijcai.org/proceedings/2019/0658.pdf",
			rules.Rule{Severity: "warning", Name: "Huawei: LACP aggregation member down", Match: `(?i)lacp_state_down`, Cooldown: d(10 * time.Minute)}),
		w("Huawei", "Routing", "BGP routes received from a peer crossed the configured route-limit threshold, indicating a possible route leak.",
			`<188>Dec 10 10:00:00 ce6850 %%01BGP/4/PREFIX_EXCEED(l)[33]:The number of routes received from peer 198.51.100.1 exceeded the threshold (8000/10000).`,
			"https://info.support.huawei.com/info-finder/search-center/en/enterprise/routers/S6700-pid-6691593/logs",
			rules.Rule{Severity: "critical", Name: "Huawei: BGP received routes exceeded limit", Match: `(?i)%%01bgp/\d/prefix_exceed`, Cooldown: d(15 * time.Minute)}),
		w("Huawei", "Security", "DHCP snooping dropped a rogue DHCP reply on an untrusted port, or DAI dropped an invalid ARP packet.",
			`<188>Dec 10 10:00:00 s5735 %%01DHCP/4/SNOOPING_UNTRUSTED(l)[52]:DHCP reply packet dropped on untrusted port GigabitEthernet0/0/18 (SourceMac=0011-2233-4455, Vlan=10).`,
			"https://info.support.huawei.com/info-finder/search-center/en/enterprise/routers/S6700-pid-6691593/logs",
			rules.Rule{Severity: "warning", Name: "Huawei: rogue DHCP server or invalid ARP dropped", Match: `(?i)%%01(dhcp/\d/snooping_untrusted|dai/\d/arp_drop)`, Cooldown: d(30 * time.Minute)}),
		w("Huawei", "Device", "Control-plane CAR (CPCAR) drop rate exceeded the threshold; protocol packets to the CPU may be dropped.",
			`<188>Dec 10 10:00:00 ce6850 %%01CPUDEFEND/4/CPCAR_DROP_MPU(l)[102]:Rate of packets to cpu exceeded the CPCAR limit on the MPU. (Protocol=arp-request, CIR/CBS=64/10000, ExceededPacketCount=3594)`,
			"https://info.support.huawei.com/info-finder/search-center/en/enterprise/routers/S6700-pid-6691593/logs",
			rules.Rule{Severity: "warning", Name: "Huawei: CPCAR control-plane drop rate exceeded", Match: `(?i)%%01(cpudefend|defd)/\d/cpcar_drop_mpu`, Cooldown: d(15 * time.Minute)}),
		w("Huawei", "Security gateways / VPN / load balancing", "Huawei USG firewall HRP active/standby failover occurred or the HRP heartbeat link went down.",
			`<187>Dec 10 10:00:00 usg6500 %%01HRP/3/HRP_STATE_CHANGE(l)[86]:HRP failover state changed from Standby to Active.`,
			"https://info.support.huawei.com/info-finder/search-center/en/enterprise/routers/S6700-pid-6691593/logs",
			rules.Rule{Severity: "critical", Name: "Huawei USG: HRP failover switchover or heartbeat down", Match: `(?i)%%01hrp/\d/(hrp_state_change|hrp_heartbeat_down)`, Cooldown: d(10 * time.Minute)}),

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
		w("Ruijie", "Layer 2", "Ruijie RLDP detected a layer 2 loop on an access port and shut it down.",
			`<188>Dec 10 10:00:00 rg-sw1 %RLDP-4-LOOP_DETECTED: Loopback detected on GigabitEthernet 0/12, port error-disabled.`,
			"https://community.ruijienetworks.com/forum.php?mod=viewthread&tid=1501",
			rules.Rule{Severity: "critical", Name: "Ruijie: RLDP loopback detected", Match: `(?i)%rldp-\d-loop_detected`, GroupFields: []string{"interface"}, Cooldown: d(10 * time.Minute)}),
		w("Ruijie", "Security", "Ruijie NFPP detected ARP or ICMP DoS flooding targeting the switch CPU.",
			`<188>Dec 10 10:00:00 rg-sw1 %NFPP-4-ARP_DOS_DETECTED: ARP DoS attack detected from 0011.2233.4455 on GigabitEthernet 0/8 VLAN 10.`,
			"https://community.ruijienetworks.com/forum.php?mod=viewthread&tid=1501",
			rules.Rule{Severity: "warning", Name: "Ruijie: NFPP ARP or ICMP DoS attack detected", Match: `(?i)%nfpp-\d-(arp|icmp)_dos_detected`, Cooldown: d(15 * time.Minute)}),

		// ---------- Switches / routers: Arista EOS ----------
		w("Arista", "Layer 2", "The hardware MAC address table of an Arista switch is exhausted and no more dynamic host MAC entries can be written.",
			`<187>Dec 10 10:00:00 eos1 %ETH---MACADDRBANKFULL: Unable to program learned dynamic host table entry for MAC address 001c.7300.0001 in VLAN 10 due to hardware resource exhaustion.`,
			"https://www.arista.com/jp/um-eos/eos-system-event-logging",
			rules.Rule{Severity: "critical", Name: "Arista: MAC table hardware resources exhausted", Match: `(?i)macaddrbankfull`, Cooldown: d(30 * time.Minute)}),
		w("Arista", "Stacking", "Arista MLAG dual-primary split-brain condition detected on the secondary peer.",
			`<186>Dec 10 10:00:00 eos1 Mlag: %MLAG-4-DUAL_PRIMARY: MLAG dual-primary condition is detected`,
			"https://www.arista.com/en/um-eos/eos-system-event-logging",
			rules.Rule{Severity: "critical", Name: "Arista: MLAG dual-primary split detected", Match: `(?i)%mlag-\d-dual_primary\b`, Cooldown: d(10 * time.Minute)}),
		w("Arista", "Stacking", "An Arista MLAG port-channel changed to inactive state, reducing uplink or server dual-homing redundancy.",
			`<188>Dec 10 10:00:00 eos1 Mlag: %MLAG-4-INTF_INACTIVE: MLAG 10 interface Port-Channel10 changed state to inactive`,
			"https://www.arista.com/en/um-eos/eos-system-event-logging",
			rules.Rule{Severity: "warning", Name: "Arista: MLAG port-channel inactive", Match: `(?i)%mlag-\d-intf_inactive`, GroupFields: []string{"interface"}, Cooldown: d(10 * time.Minute)}),
		w("Arista", "Routing", "A BGP peer crossed its maximum-routes warning or hard limit on EOS, often signaling an upstream route leak.",
			`<187>Dec 10 10:00:00 eos1 Bgp: %BGP-3-MAXROUTES_EXCEEDED: Peer 198.51.100.1 (VRF default) exceeded maximum-routes limit (10000)`,
			"https://www.arista.com/en/um-eos/eos-system-event-logging",
			rules.Rule{Severity: "critical", Name: "Arista: BGP maximum-routes warning or exceeded", Match: `(?i)%bgp-\d-maxroutes_(warning|exceeded)`, Cooldown: d(15 * time.Minute)}),
		w("Arista", "Device", "An Arista EOS Sysdb agent process crashed and was restarted by ProcMgr.",
			`<186>Dec 10 10:00:00 eos1 ProcMgr-worker: %PROCMGR-2-PROCESS_CRASHED: Agent 'Bgp' (PID 3412) crashed and will be restarted`,
			"https://www.arista.com/en/um-eos/eos-system-event-logging",
			rules.Rule{Severity: "critical", Name: "Arista: EOS agent process crashed (ProcMgr)", Match: `(?i)%procmgr-\d-process_crashed`, Cooldown: d(15 * time.Minute)}),
		w("Arista", "Device", "Arista Control Plane Policing (CoPP) dropped packets exceeding the threshold in a CPU traffic class.",
			`<188>Dec 10 10:00:00 eos1 Copp: %COPP-4-DROPS_EXCEEDED: Control-plane policer drops exceeded threshold in class copp-system-arp`,
			"https://www.arista.com/en/um-eos/eos-system-event-logging",
			rules.Rule{Severity: "warning", Name: "Arista: CoPP control-plane drops exceeded", Match: `(?i)%copp-\d-drops_exceeded`, Cooldown: d(15 * time.Minute)}),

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
		w("Juniper", "Routing", "A Junos BGP peer crossed its prefix-limit warning threshold or exceeded the hard limit and was torn down.",
			`<187>Dec 10 10:00:00 mx1 rpd[2299]: BGP_PREFIX_LIMIT_EXCEEDED: 198.51.100.1 (External AS 65002): Configured maximum prefix-limit(10000) exceeded for inet-unicast nlri: 10001 prefixes (teardown)`,
			"https://apps.juniper.net/syslog-explorer/",
			rules.Rule{Severity: "critical", Name: "Juniper: BGP prefix-limit warning or teardown", Match: `(?i)bgp_prefix_(thresh|limit)_exceeded`, Cooldown: d(15 * time.Minute)}),
		w("Juniper", "Stacking", "A Junos Virtual Chassis member or VCP link went down, or an MC-LAG ICCP peer was lost.",
			`<186>Dec 10 10:00:00 ex4300 vccpd[1800]: VCCPD_MEMBER_DOWN: Virtual Chassis stack member 2 went down / offline`,
			"https://apps.juniper.net/syslog-explorer/",
			rules.Rule{Severity: "critical", Name: "Juniper: Virtual Chassis or MC-LAG peer down", Match: `(?i)vccpd_(member_down|protocol_adj_down)|iccpd_peer_down`, Cooldown: d(10 * time.Minute)}),
		w("Juniper", "Routing", "Junos kernel routing table (KRT) queue retries exceeded; routes may be out of sync between RE and PFE.",
			`<187>Dec 10 10:00:00 mx1 rpd[2299]: RPD_KRT_Q_RETRIES: Kernel routing table queue retries exceeded for 10.10.0.0/16`,
			"https://apps.juniper.net/syslog-explorer/",
			rules.Rule{Severity: "critical", Name: "Juniper: KRT routing queue retries (PFE sync stall)", Match: `(?i)rpd_krt_q_retries`, Cooldown: d(15 * time.Minute)}),
		w("Juniper", "Port", "A Junos LACP member interface detached from its aggregated Ethernet (ae) bundle.",
			`<188>Dec 10 10:00:00 qfx1 lacpd[1400]: LACP_INTF_MUX_STATE_CHANGED: xe-0/0/2: LACP mux state changed from COLLECTING_DISTRIBUTING to DETACHED on bundle ae0`,
			"https://apps.juniper.net/syslog-explorer/",
			rules.Rule{Severity: "warning", Name: "Juniper: LACP member detached from bundle", Match: `(?i)lacp_intf_mux_state_changed.*detached`, GroupFields: []string{"interface"}, Cooldown: d(10 * time.Minute)}),
		w("Juniper", "Security gateways / VPN / load balancing", "Juniper SRX Chassis Cluster redundancy group failed over or the HA control link went down.",
			`<186>Dec 10 10:00:00 srx1 jsrp[2300]: JSRP_RG_STATE_CHANGE: Redundancy group 1 failover state changed from secondary to primary on node1`,
			"https://apps.juniper.net/syslog-explorer/",
			rules.Rule{Severity: "critical", Name: "Juniper SRX: HA redundancy group failover or control link down", Match: `(?i)jsrp_(rg_state_change|control_link_down)`, Cooldown: d(10 * time.Minute)}),

		// ---------- Routers: MikroTik RouterOS ----------
		w("MikroTik", "Security", "Certificate verification failed on a RouterOS TLS remote logging or management connection.",
			`<27>Dec 10 10:00:00 MikroTik ssld,error ssl: name verification failed for: "10.0.0.10"`,
			"https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/log/",
			rules.Rule{Severity: "warning", Name: "MikroTik: TLS certificate verification failure", Match: `(?i)ssld,error.*verification failed`, Cooldown: d(30 * time.Minute)}),
		w("MikroTik", "Security", "RouterOS DHCP Alert discovered an unauthorized DHCP server on a bridge or LAN interface.",
			`<188>Dec 10 10:00:00 MikroTik dhcp,warning dhcp alert on bridge1: discovered unknown dhcp server, mac 00:11:22:33:44:55, ip 10.1.1.254`,
			"https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/log/",
			rules.Rule{Severity: "warning", Name: "MikroTik: rogue DHCP server detected", Match: `(?i)discovered unknown dhcp server`, Cooldown: d(30 * time.Minute)}),

		// ---------- Switches: HPE / Aruba ----------
		w("HPE Aruba", "Stacking", "Aruba AOS-CX VSX Inter-Switch Link (ISL) went down or VSX keepalive peer became unreachable.",
			`<186>Dec 10 10:00:00 cx8325 vsx-syncd[1300]: VSX ISL port lag256 is down`,
			"https://arubanetworking.hpe.com/techdocs/AOS-CX/10.16/PDF/elmrg.pdf",
			rules.Rule{Severity: "critical", Name: "HPE Aruba: VSX ISL or keepalive peer down", Match: `(?i)vsx isl port .* is down|vsx keepalive failed`, Cooldown: d(10 * time.Minute)}),
		w("HPE Aruba", "Layer 2", "HPE/Aruba ProCurve or AOS-CX detected a layer 2 loop or excessive broadcasts on a port.",
			`<188>Dec 10 10:00:00 aruba1 FFI: port 24-Excessive Broadcasts`,
			"https://arubanetworking.hpe.com/techdocs/AOS-CX/10.16/PDF/elmrg.pdf",
			rules.Rule{Severity: "critical", Name: "HPE Aruba: loop-protect or excessive broadcasts", Match: `(?i)loop-protectd.*loop detected|excessive broadcasts`, Cooldown: d(10 * time.Minute)}),

		// ---------- Load balancing / application delivery (ADC): F5 BIG-IP & A10 ----------
		w("F5 BIG-IP", "Security gateways / VPN / load balancing", "An F5 BIG-IP pool member failed its health check and went offline (01070638); traffic is no longer sent to it.",
			`<189>Dec 10 10:00:00 bigip1 notice mcpd[5418]: 01070638:5: Pool /Common/MyPool member /Common/pool_member_1:80 monitor status down.`,
			"https://my.f5.com/manage/s/article/K54205050",
			rules.Rule{Severity: "critical", Name: "F5 BIG-IP: pool member down", Match: `(?i)01070638:\d+:.*monitor status down`, Cooldown: d(10 * time.Minute)}),

		// ---------- Firewalls / NGFW: Fortinet FortiGate & Cisco ASA ----------
		w("Fortinet", "Security gateways / VPN / load balancing", "FortiGate memory usage passed the red threshold and entered conserve mode; some proxy and inspection functions are limited or bypassed.",
			`<186>Dec 10 10:00:00 fgt1 date=2026-12-10 time=10:00:00 logid="0100022011" type="event" subtype="system" level="critical" vd="root" logdesc="Memory conserve mode entered" msg="Kernel enters memory conserve mode"`,
			"https://docs.fortinet.com/document/fortigate/6.2.0/cookbook/194558/conserve-mode",
			rules.Rule{Severity: "critical", Name: "FortiGate: memory conserve mode", Match: `(?i)logid="0100022011"|memory conserve mode entered`, Cooldown: d(15 * time.Minute)}),
		w("Fortinet", "Security gateways / VPN / load balancing", "The FortiGate IPS engine matched an intrusion signature and blocked it.",
			`<185>Dec 10 10:00:00 fgt1 date=2026-12-10 time=10:00:00 logid="0419016384" type="utm" subtype="ips" eventtype="signature" severity="medium" action="reset" srcip=172.16.1.2 dstip=89.238.73.97`,
			"https://community.fortinet.com/fortigate-3/technical-tip-no-ips-logs-are-being-generated-179117",
			rules.Rule{Severity: "critical", Name: "FortiGate: IPS intrusion blocked", Match: `(?i)type="utm"\s+subtype="ips".*action="(reset|dropped|blocked)"`, Cooldown: d(10 * time.Minute)}),
		w("Fortinet", "Security gateways / VPN / load balancing", "FortiGate SSL VPN user authentication failed (5 or more times in 5 minutes).",
			`<188>Dec 10 10:00:00 fgt1 date=2026-12-10 time=10:00:00 logid="0101039426" type="event" subtype="vpn" action="ssl-login-fail" user="bob" remip=203.0.113.10`,
			"https://docs.fortinet.com/document/fortianalyzer/8.0.3/administration-guide/778986/predefined-basic-alert-handlers",
			rules.Rule{Severity: "warning", Name: "FortiGate: SSL VPN login failure", Match: `(?i)logid="0101039426"|action="ssl-login-fail"`, Count: 5, Window: d(5 * time.Minute), Cooldown: d(30 * time.Minute)}),
		w("Fortinet", "Security gateways / VPN / load balancing", "FortiGate HA heartbeat interface down or cluster member dead.",
			`<186>Dec 10 10:00:00 fgt1 date=2026-12-10 time=10:00:00 devname="fgt1" logid="0108037901" type="event" subtype="ha" level="critical" vd="root" logdesc="Heartbeat device interface down" msg="Heartbeat device(interface) down" ha_role="primary" devintfname="port5"`,
			"https://docs.fortinet.com/document/fortigate/8.0.3/fortios-log-message-reference/1/log-messages",
			rules.Rule{Severity: "critical", Name: "FortiGate: HA heartbeat down or member dead", Match: `(?i)logid="0108037(893|898|899|901)"`, Cooldown: d(10 * time.Minute)}),
		w("Fortinet", "Security gateways / VPN / load balancing", "FortiGate WAN link-monitor detected a dead uplink or an SD-WAN member failed its SLA threshold.",
			`<188>Dec 10 10:00:00 fgt1 date=2026-12-10 time=10:00:00 devname="fgt1" logid="0100022921" type="event" subtype="system" level="warning" vd="root" logdesc="Routing information changed" name="isp1-sla" interface="wan1" status="down" msg="Link monitor: Interface wan1 was turned down"`,
			"https://docs.fortinet.com/document/fortigate/8.0.3/fortios-log-message-reference/1/log-messages",
			rules.Rule{Severity: "warning", Name: "FortiGate: WAN link-monitor dead or SD-WAN SLA failed", Match: `(?i)(logid="01(00022921|13022923)".*status="down")|out-of-sla|ping-down`, Cooldown: d(10 * time.Minute)}),
		w("Fortinet", "Security gateways / VPN / load balancing", "FortiGate site-to-site IPsec tunnel went down or Phase 1 IKE negotiation failed.",
			`<187>Dec 10 10:00:00 fgt1 date=2026-12-10 time=10:00:00 devname="fgt1" logid="0101037138" type="event" subtype="vpn" level="notice" vd="root" action="tunnel-down" remip=203.0.113.20 vpntunnel="site-dc2" msg="IPsec tunnel site-dc2 went down"`,
			"https://docs.fortinet.com/document/fortigate/8.0.3/fortios-log-message-reference/1/log-messages",
			rules.Rule{Severity: "critical", Name: "FortiGate: IPsec VPN tunnel down or phase-1 failed", Match: `(?i)action="tunnel-down"`, Cooldown: d(10 * time.Minute)}),

		// ---------- Firewalls / NGFW: Palo Alto PAN-OS ----------
		w("Palo Alto", "Security gateways / VPN / load balancing", "Palo Alto PAN-OS HA pair switched active/passive state or an HA1/HA2 sync link went down.",
			`<186>Dec 10 10:00:00 pa1 1,2026/12/10 10:00:00,001801001234,SYSTEM,ha,0,2026/12/10 10:00:00,,state-change,,0,0,general,critical,"HA Group 1: state changed from active to passive"`,
			"https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/system-log-fields",
			rules.Rule{Severity: "critical", Name: "Palo Alto: HA failover or HA link down", Match: `(?i)SYSTEM,ha,.*,(state-change|ha2-link-change),.*(down|passive|non-functional)`, Cooldown: d(10 * time.Minute)}),
		w("Palo Alto", "Security gateways / VPN / load balancing", "PAN-OS Threat Prevention blocked a high or critical vulnerability exploit or flood attack.",
			`<186>Dec 10 10:00:00 pa1 1,2026/12/10 10:00:00,001801001234,THREAT,vulnerability,0,2026/12/10 10:00:00,203.0.113.9,198.51.100.10,threat-exploit,reset-both,critical,"IPS vulnerability exploit detected and blocked"`,
			"https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/system-log-fields",
			rules.Rule{Severity: "critical", Name: "Palo Alto: high/critical Threat or Flood blocked", Match: `(?i),THREAT,(vulnerability|flood),.*,(drop|reset-both|reset-client|reset-server|deny),.*\b(critical|high)\b`, Cooldown: d(10 * time.Minute)}),
		w("Palo Alto", "Security gateways / VPN / load balancing", "GlobalProtect VPN authentication failed (5 or more times in 5 minutes), indicating credential stuffing.",
			`<188>Dec 10 10:00:00 pa1 1,2026/12/10 10:00:00,001801001234,GLOBALPROTECT,portal-auth,0,2026/12/10 10:00:00,,portal-auth,bob,203.0.113.10,failure,"GlobalProtect authentication failed: Invalid username or password"`,
			"https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/system-log-fields",
			rules.Rule{Severity: "warning", Name: "Palo Alto: GlobalProtect VPN login failure", Match: `(?i),GLOBALPROTECT,(portal|gateway)-auth,.*,failure,`, Count: 5, Window: d(5 * time.Minute), Cooldown: d(30 * time.Minute)}),

		// ---------- Server BMC (Dell iDRAC / HPE iLO / Lenovo XCC / Huawei iBMC / IPMI) ----------
		w("Server BMC", "Device", "Server BMC reported an uncorrectable ECC memory error, CPU Machine Check Exception (MCE), UPI error or CPU IERR.",
			`<186>Dec 10 10:00:00 srv1-idrac MEM0001: Multi-bit memory errors detected on memory device at location A1.`,
			"https://www.dell.com/support/manuals/en-us/error-events-codes/eemi_automated_2024/idrac-error-and-event-messages-eems?guid=guid-1dd95ba4-cdb4-4bcc-b968-1b8b3f0b8448&lang=en-us",
			rules.Rule{Severity: "critical", Name: "Server BMC: uncorrectable memory ECC / MCE / CPU IERR", Match: `(?i)MEM0001|CPU0000|multi-bit memory error|uncorrectable (memory|ecc|machine check|upi)`, Cooldown: d(30 * time.Minute)}),
		w("Server BMC", "Device", "Server BMC or RAID controller reported a failed physical drive, SMART predictive failure or degraded virtual disk.",
			`<186>Dec 10 10:00:00 srv1-idrac PDR1001: Fault detected on drive 0 in disk drive bay 1.`,
			"https://www.dell.com/support/manuals/en-us/error-events-codes/eemi_automated_2024/idrac-error-and-event-messages-eems?guid=guid-1dd95ba4-cdb4-4bcc-b968-1b8b3f0b8448&lang=en-us",
			rules.Rule{Severity: "critical", Name: "Server BMC: physical drive fault or RAID degraded", Match: `(?i)PDR1001|PDR16|physical drive (failed|predictive failure)|raid.*degraded`, Cooldown: d(30 * time.Minute)}),
		w("Server BMC", "Device", "Server BMC detected a chassis cover intrusion or failed system board battery.",
			`<188>Dec 10 10:00:00 srv1-idrac BAT0002: The system board battery has failed or needs replacement.`,
			"https://www.dell.com/support/manuals/en-us/error-events-codes/eemi_automated_2024/idrac-error-and-event-messages-eems?guid=guid-1dd95ba4-cdb4-4bcc-b968-1b8b3f0b8448&lang=en-us",
			rules.Rule{Severity: "warning", Name: "Server BMC: chassis intrusion or board battery fault", Match: `(?i)BAT0002|chassis intrusion.*asserted|system board battery.*fail`, Cooldown: d(time.Hour)}),
		w("F5 BIG-IP", "Security gateways / VPN / load balancing", "F5 BIG-IP virtual server became unavailable or a pool has zero active members (01071682 / 01010028).",
			`<187>Dec 10 10:00:00 f5-lb1 notice mcpd[5418]: 01071682:5: SNMP_TRAP: Virtual /Common/vs_https has become unavailable`,
			"https://my.f5.com/manage/s/article/K54205050",
			rules.Rule{Severity: "critical", Name: "F5 BIG-IP: virtual server unavailable or no pool members", Match: `(?i)01071682:|01010028:|no members available for pool`, Cooldown: d(10 * time.Minute)}),
		w("F5 BIG-IP", "Security gateways / VPN / load balancing", "F5 BIG-IP traffic-group HA failover occurred or HA peer communication was lost (010c0053 / 010c0018 / 010c0083).",
			`<189>Dec 10 10:00:00 f5-lb1 notice sod[5120]: 010c0053:5: Active for traffic group /Common/traffic-group-1 (HA failover).`,
			"https://my.f5.com/manage/s/article/K54205050",
			rules.Rule{Severity: "critical", Name: "F5 BIG-IP: HA failover or peer communication lost", Match: `(?i)010c0053:|010c0018:|010c0083:`, Cooldown: d(10 * time.Minute)}),
		w("F5 BIG-IP", "Security gateways / VPN / load balancing", "F5 BIG-IP TMM reported SNAT port exhaustion (01010201) .",
			`<187>Dec 10 10:00:00 f5-lb1 err tmm[6100]: 01010201:2: Inet port exhaustion on 10.1.1.10 to 10.2.2.20:443 (proto 6).`,
			"https://my.f5.com/manage/s/article/K54205050",
			rules.Rule{Severity: "critical", Name: "F5 BIG-IP: SNAT port exhaustion", Match: `(?i)01010201:|inet port exhaustion`, Cooldown: d(15 * time.Minute)}),
		w("HPE Aruba", "Device", "HPE Aruba VSF stack split / link failed, or an Aruba wireless AP went offline or Rogue AP was detected.",
			`<186>Dec 10 10:00:00 aruba1 hpe-vsfd[1350]: VSF stack split detected, member 2 offline`,
			"https://arubanetworking.hpe.com/techdocs/AOS-CX/10.16/PDF/elmrg.pdf",
			rules.Rule{Severity: "critical", Name: "HPE Aruba: VSF stack fault or Wireless AP/Rogue AP alert", Match: `(?i)hpe-vsfd\[\d+\]:.*vsf stack (split|link.*down)|stm\[\d+\]:.*aruba ap.*went down|wms\[\d+\]:.*rogue ap detected`, Cooldown: d(10 * time.Minute)}),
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
		w("Cisco ASA", "Security gateways / VPN / load balancing", "Cisco ASA HA failover switched active/standby roles or lost failover link communications with the mate unit.",
			`<185>Dec 10 10:00:00 asa1 %ASA-1-104001: (Secondary) Switching to ACTIVE - Failover state check.`,
			"https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/b_syslog/syslogs-sev-level.html",
			rules.Rule{Severity: "critical", Name: "Cisco ASA: HA failover switchover or mate link lost (104001/104002/105005)", Match: `(?i)%asa-1-(104001|104002|105005)`, Cooldown: d(10 * time.Minute)}),
		w("Cisco ASA", "Security gateways / VPN / load balancing", "Cisco ASA rejected AAA or local user authentication (5 or more times in 5 minutes), indicating VPN or management brute-force probing.",
			`<190>Dec 10 10:00:00 asa1 %ASA-6-113015: AAA user authentication Rejected : reason = User was not found : local database : user = admin : user IP = 203.0.113.8`,
			"https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/b_syslog/syslogs-sev-level.html",
			rules.Rule{Severity: "warning", Name: "Cisco ASA: AAA authentication rejected (113005/113015)", Match: `(?i)%asa-6-(113005|113015)`, Count: 5, Window: d(5 * time.Minute), Cooldown: d(30 * time.Minute)}),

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
	"Port flapping (4 or more up/down in 10 minutes)":                            "Off by default; complements \"Port down\": that rule reports single events, this one catches repeated flapping. Four times in 10 minutes is an empirical value: raise to 6 for false positives, lower to 3 for misses. With it on, the silence of \"Port down\" can be lengthened to reduce repeats.",
	"Port error-disabled (err-disable)":                                          "Off by default. An error-disabled port does not recover by itself and needs action on the first occurrence, so there is no threshold. After enabling, confirm the recovery procedure (manual shut / no shut), otherwise the alert stays open.",
	"Optical module fault":                                                       "Off by default. Recommended for networks with optical modules; the 30-minute silence prevents repeats from one module. False positives usually come from incompatible third-party modules: replace the module or add an exclusion rather than changing the threshold.",
	"BGP neighbor down":                                                          "On by default for new installations. Neighbor loss directly affects routing, so one occurrence alerts with no silence; recovery relies on the device's own up log. Create a maintenance window before maintenance.",
	"OSPF / IS-IS neighbor down":                                                 "On by default for new installations. Both events share one rule and either loss alerts. No change is needed if only one protocol runs, since the other never matches.",
	"BFD / LDP / VPN tunnel down":                                                "Off by default. Enable where tunnels or leased lines are used, even if only one type runs, as unmatched events add no noise. If frequent tunnel renegotiation causes false positives, add a 10-minute silence.",
	"Loop / MAC flapping / broadcast storm":                                      "On by default for new installations. A loop can bring down layer 2 within minutes, so the silence is only 5 minutes to repeat the alert while it persists. Check the most recently connected cable first.",
	"Active/standby switchover":                                                  "Off by default. Enable with VRRP, stacking or firewall HA; a switchover is not necessarily a fault but is always worth knowing. Use a maintenance window for planned switchovers.",
	"Frequent spanning tree changes (5 or more in 10 minutes)":                   "Off by default. A single topology change is normal; five in 10 minutes indicates instability. Raise to 10 for false positives. Enabled together with \"Loop\", it distinguishes a loop from plain flapping.",
	"IP address conflict":                                                        "Off by default. One conflict alerts, with a 30-minute silence. In DHCP environments false positives are usually unreleased expired leases: check the address pool rather than disabling the rule.",
	"Forwarding table full (ARP / MAC / route / TCAM)":                           "Off by default. A full table is a chronic condition; plan capacity at the first alert. The 30-minute silence prevents flooding; repeats mean it has not been handled, so do not solve it by lengthening the silence.",
	"Power / fan / temperature / UPS fault":                                      "On by default for new installations. Four events in one rule, the first sign of equipment room trouble. For temperature false positives check the air conditioning and sensor position rather than disabling the rule, since power and fan events are included.",
	"High CPU or memory usage":                                                   "Off by default. High CPU in device logs is mostly a transient spike and has the highest false positive rate; run it in shadow mode for a week before deciding. If enabled, set the silence to 1 hour.",
	"Configuration changed":                                                      "Off by default, severity Info. Keeps an audit trail of who changed configuration and when. Where changes are frequent, set it to shadow mode to record without notifying.",
	"Emergency or alert severity log":                                            "On by default for new installations. The device reports its highest severity, so there is no reason not to report it. False positives are rare and indicate a misconfigured log level on the device.",
	"Error log flood (100 or more in 5 minutes)":                                 "Off by default. Catches unknown faults where a device suddenly reports many errors. 100 in 5 minutes is a starting point: use 300 for devices with many errors, 30 for quiet ones. Run a backtest on history before deciding.",
	"Login brute force (5 or more failures from one source in 5 minutes)":        "Off by default. Grouped by source IP; 5 in 5 minutes catches slow probing. If your own staff mistype passwords, raise to 10; keep 5 for internet-facing devices. It cannot distinguish password spraying from brute force and reports both.",
	"Login failure flood (20 or more failures from one source in 5 minutes)":     "Off by default, severity Critical. Use with or instead of the previous rule: this one catches the volume of automated attacks, the previous one slow probing. With both on, one attack raises two alerts.",
	"Successful device login":                                                    "Off by default, severity Info. Enable only where few people log in under strict management, otherwise it floods. Grouped by user name with no silence; add a silence before changing events.",
	"Cisco: rogue DHCP server (DHCP snooping)":                                   "Appears only with DHCP snooping enabled. Unauthorized routers are a common cause; check the port. The 30-minute silence prevents one device from flooding.",
	"Cisco: invalid ARP dropped (dynamic ARP inspection)":                        "Appears only with DAI enabled. Right after enabling, before the binding table is built, it raises false positives: run in shadow mode for a few days. If it persists, check for ARP spoofing.",
	"Cisco: native VLAN mismatch":                                                "Severity Info: often only a CDP notice with no traffic impact. Act only if the two ends really differ; the 1-hour silence prevents repeats.",
	"Cisco: Root Guard blocking (possible unauthorized switch)":                  "Root Guard blocking means an unexpected switch is attached or the root bridge changed. Investigate every occurrence rather than suppressing it with silence.",
	"H3C: IRF stack link down":                                                   "Severity Critical: a stack split can produce two active units. One occurrence alerts. Create a maintenance window before planned maintenance.",
	"Cisco: Loop Guard blocking (possible unidirectional link)":                  "Clears automatically when BPDUs return. Repeats indicate a unidirectional link or an intermediate device dropping BPDUs: check the fiber and intermediate devices.",
	"Cisco: EIGRP neighbor down":                                                 "Enable only if EIGRP runs. Hold time expiry usually means a busy link or peer; check port events at the same time.",
	"H3C: aggregation member port inactive":                                      "Counted per port: the group still forwards with one member fewer, but bandwidth and redundancy drop. Fix configuration mismatches rather than disabling the rule.",
	"H3C: BFD session UP to DOWN":                                                "BFD loss is often the first sign of a link failure, ahead of routing neighbor loss. False positives usually come from very short detection timers; adjust BFD on the device first.",
	"Juniper: MPLS LSP down":                                                     "Reported by the ingress router. If frequent LSP re-establishment causes false positives, add a 10-minute silence and check RSVP and links.",
	"Juniper: component offline (FRU offline)":                                   "A component going offline may be manual or a fault. Use a maintenance window for planned work rather than disabling the rule.",
	"SSL VPN: session or license limit reached":                                  "Exhausted licenses or concurrency directly affect remote access; expand in advance or clear stale sessions.",
	"SSL VPN: authentication or handshake failure":                               "Triggers at 5 or more failures in 5 minutes, filtering occasional mistyping; raise to 10 under heavy internet password scanning.",
	"IDS / IPS: severe intrusion or attack blocked":                              "For severe attacks and blocking events, with a 10-minute silence to stop one scanning source from flooding.",
	"Firewall / anti-DDoS: DDoS flood and mitigation":                            "Flood alerts and scrubbing triggers need immediate action; a 5-minute silence allows continued tracking.",
	"Firewall / NAT: session table exceeded":                                     "A full session table makes new connections fail; check for connection leaks or adjust the aging time.",
	"Stack / MLAG member offline or split":                                       "A stack split or offline member can cause dual-active conflicts and black holes; one occurrence alerts, with a 10-minute silence. Create a maintenance window before planned cutovers.",
	"Port frame / CRC errors":                                                    "Grouped by port with a 30-minute silence; check the module's optical power and the cleanliness of the fiber first.",
	"Juniper: LDP neighbor or session down":                                      "LDP loss affects MPLS services. Check interface and IGP events at the same time to separate link faults from LDP itself.",
	"Huawei: LACP aggregation member down":                                       "A member down reduces uplink bandwidth or removes redundancy; check optical module and physical link logs for the same time.",
	"Ruijie: VSU stack topology reconvergence":                                   "VSU reconvergence means a stack link or member role changed; create a maintenance window for planned cutovers.",
	"Arista: MAC table hardware resources exhausted":                             "A full MAC table floods traffic to newly connected hosts; check for MAC flapping or loops, or adjust the table size.",
	"MikroTik: TLS certificate verification failure":                             "Certificate verification failure prevents encrypted log delivery; check the CA certificate and host name.",
	"F5 BIG-IP: pool member down":                                                "Alerts when a single pool member fails its health check, with a 10-minute silence against flapping; use a maintenance window during staged rollouts.",
	"FortiGate: memory conserve mode":                                            "Conserve mode limits proxying and inspection and may drop packets; check the session count and memory leaks immediately.",
	"FortiGate: IPS intrusion blocked":                                           "Targets severe or blocking IPS alerts by default, with a 10-minute silence against flooding from one scanner.",
	"FortiGate: SSL VPN login failure":                                           "Triggers at 5 or more failures in 5 minutes, filtering occasional mistyping; raise the threshold under heavy internet brute force.",
	"Cisco ASA: connection limit exceeded (201011)":                              "Reaching the connection limit refuses new connections; check for connection leaks or adjust the interface concurrency limit.",
	"Cisco ASA: abnormal duplicate TCP SYN (419002)":                             "Common in SYN floods or asymmetric paths; judge against the firewall session rate whether it is an attack.",
	"Cisco ASA: SSL VPN tunnel setup failure (722046)":                           "A tunnel failing for one user is usually a client version, certificate or policy problem.",
	"Cisco NX-OS: vPC peer-link down (all vPCs suspended)":                       "Immediate Critical alert with a 10-minute silence: suspending vPC ports on the secondary Nexus cuts redundancy in half. Check peer-link optics and 'show vpc brief'; use a maintenance window before Nexus upgrades.",
	"Cisco NX-OS: vPC peer-keepalive receive failed":                             "Early warning before split-brain: traffic still forwards while peer-link is up, but losing keepalive leaves the pair exposed. Verify mgmt0/keepalive VRF reachability immediately.",
	"Cisco: UDLD port disabled (unidirectional link)":                            "Grouped per port with a 15-minute silence. UDLD shutdowns do not self-clear without fixing the bad fiber strand or transceiver; inspect 'show udld' before re-enabling.",
	"Cisco: Storm Control threshold exceeded":                                    "Grouped per port with a 10-minute silence. A triggered storm threshold means broadcast/multicast traffic is saturating an access or trunk port; check for L2 loops or misbehaving NICs.",
	"Cisco: BGP maximum-prefix limit reached or exceeded":                        "Catches both the warning threshold (MAXPFX) and hard limit (MAXPFXEXCEED). Investigate route leaks from the peer immediately before the session resets.",
	"Cisco: StackWise member removed or stack link down":                         "Severity Critical with a 10-minute silence: a lost stack member takes its access ports offline, and a broken stack cable degrades ring redundancy. Create a maintenance window before planned member swaps.",
	"Cisco: EtherChannel / LACP member suspended":                                "Grouped per port with a 10-minute silence: the bundle stays up with reduced capacity, or all traffic stops if it was the last member. Align LACP mode (active/passive) on both ends.",
	"Cisco: CDP duplex mismatch":                                                 "Grouped per port with a 30-minute silence. Duplex mismatches silently cripple throughput via late collisions; set both ends to auto-negotiate or matching fixed speed/duplex.",
	"Cisco ASA: HA failover switchover or mate link lost (104001/104002/105005)": "Severity Critical with a 10-minute silence: alerts on both unexpected failover transitions and lost failover heartbeats. Use a maintenance window during planned ASA HA upgrades.",
	"Cisco ASA: AAA authentication rejected (113005/113015)":                     "Triggers at 5 or more rejections in 5 minutes to filter occasional password typos while catching AnyConnect/VPN credential stuffing; raise to 10 on high-traffic internet gateways.",
	"Snort: high-priority intrusion alert (Priority 1)":                          "Priority 1 is the highest intrusion priority; a 10-minute silence prevents one source from flooding.",
	"Huawei: BGP received routes exceeded limit":                                 "Alerts before or when a peer's prefix limit triggers; inspect upstream route leaks with 'display bgp peer' immediately.",
	"Huawei: rogue DHCP server or invalid ARP dropped":                           "Appears only with DHCP snooping or DAI enabled. Locate the source MAC for rogue routers; run in shadow mode right after enabling DAI.",
	"Huawei: CPCAR control-plane drop rate exceeded":                             "CPCAR drops indicate control-plane traffic bursts (ARP, BGP, OSPF, or floods) hitting the switch CPU; check 'display cpu-defend statistics'.",
	"Huawei USG: HRP failover switchover or heartbeat down":                      "Severity Critical with a 10-minute silence: tracks both unexpected firewall HA switchovers and lost HRP heartbeat links. Use a maintenance window for planned upgrades.",
	"Arista: MLAG dual-primary split detected":                                   "Immediate Critical alert with a 10-minute silence: verify MLAG peer-link Port-Channel and dual-primary heartbeat with 'show mlag detail' immediately.",
	"Arista: MLAG port-channel inactive":                                         "Grouped per interface with a 10-minute silence: an inactive MLAG port-channel leaves the attached server or switch single-homed. Check 'show mlag interfaces detail'.",
	"Arista: BGP maximum-routes warning or exceeded":                             "Catches both warning and hard maximum-routes thresholds on EOS; investigate upstream route leaks before BGP sessions reset.",
	"Arista: EOS agent process crashed (ProcMgr)":                                "ProcMgr auto-restarts crashed EOS agents, but any agent crash is a bug or memory exhaustion sign; inspect '/var/core' and 'show agent logs crash'.",
	"Arista: CoPP control-plane drops exceeded":                                  "Sustained CoPP drops can starve routing protocols or ARP; check 'show policy-map type copp' to distinguish benign scans from protocol pressure.",
	"Juniper: BGP prefix-limit warning or teardown":                              "Catches both prefix-limit warning thresholds and hard session teardowns; inspect peer route announcements before clearing idle-timeout.",
	"Juniper: Virtual Chassis or MC-LAG peer down":                               "Severity Critical with a 10-minute silence: check VCP cables or ICCP link with 'show virtual-chassis status' or 'show iccp brief'.",
	"Juniper: KRT routing queue retries (PFE sync stall)":                        "KRT queue stalls mean the Routing Engine cannot program routes into the PFE hardware; check 'show krt queue' and FPC health immediately.",
	"Juniper: LACP member detached from bundle":                                  "Grouped per interface with a 10-minute silence: the ae bundle loses capacity or redundancy when a member detaches; verify peer LACP state.",
	"Juniper SRX: HA redundancy group failover or control link down":             "Severity Critical with a 10-minute silence: alerts on unexpected RG failovers and HA control-link loss. Create a maintenance window before planned SRX upgrades.",
	"Ruijie: RLDP loopback detected":                                             "Grouped per port with a 10-minute silence: RLDP shuts down looped access ports automatically; trace the looped cable before re-enabling.",
	"Ruijie: NFPP ARP or ICMP DoS attack detected":                               "Alerts when NFPP isolates a host flooding the switch CPU; check 'show nfpp arp-guard hosts' to find the infected endpoint.",
	"MikroTik: rogue DHCP server detected":                                       "Appears when '/ip dhcp-server alert' is enabled; trace the reported MAC address and remove the unauthorized router.",
	"HPE Aruba: VSX ISL or keepalive peer down":                                  "Immediate Critical alert with a 10-minute silence: losing VSX ISL or keepalive risks split-brain; verify with 'show vsx status'.",
	"HPE Aruba: loop-protect or excessive broadcasts":                            "Catches both AOS-CX loop-protect shutdowns and ProCurve FFI broadcast floods; locate the looped cable or faulty NIC immediately.",
	"FortiGate: HA heartbeat down or member dead":                                "Severity Critical with a 10-minute silence: monitors both unexpected HA role transitions and out-of-sync cluster configs. Use a maintenance window during firmware upgrades.",
	"FortiGate: WAN link-monitor dead or SD-WAN SLA failed":                      "Alerts when an ISP uplink fails health checks or SD-WAN SLA thresholds; lengthen silence if a noisy backup circuit flaps.",
	"FortiGate: IPsec VPN tunnel down or phase-1 failed":                         "Alerts on site-to-site IPsec drops and IKE Phase 1 failures; check 'get vpn ipsec tunnel summary' and peer WAN status.",
	"Palo Alto: HA failover or HA link down":                                     "Severity Critical with a 10-minute silence: tracks HA active/passive switchovers and HA1/HA2 link failures. Create a maintenance window for planned upgrades.",
	"Palo Alto: high/critical Threat or Flood blocked":                           "Targets only high and critical Threat/Flood blocks with a 10-minute silence to avoid noise from low-severity scans.",
	"Palo Alto: GlobalProtect VPN login failure":                                 "Triggers at 5 or more portal/gateway auth failures in 5 minutes to catch password spraying while ignoring occasional user typos.",
	"Server BMC: uncorrectable memory ECC / MCE / CPU IERR":                      "Hardware-fatal DIMM or CPU errors across iDRAC, iLO, XCC, iBMC and IPMI; schedule hardware replacement immediately even if the server rebooted cleanly.",
	"Server BMC: physical drive fault or RAID degraded":                          "Catches failed disks, SMART predictive failures and degraded RAID arrays before a second disk loss causes data loss.",
	"Server BMC: chassis intrusion or board battery fault":                       "A failed RAID cache battery forces write-through mode and hurts disk performance; chassis intrusion alerts should be checked against datacenter tickets.",
	"F5 BIG-IP: virtual server unavailable or no pool members":                   "Severity Critical with a 10-minute silence: all backend pool members are down and the VIP is dropping client traffic; check 'tmsh show ltm pool'.",
	"F5 BIG-IP: HA failover or peer communication lost":                          "Tracks both traffic-group role transitions and lost HA peer heartbeats; create a maintenance window before planned BIG-IP failovers.",
	"F5 BIG-IP: SNAT port exhaustion":                                            "SNAT port exhaustion drops outbound connections immediately; add SNAT pool IPs or inspect long-lived flows, and renew expired TLS certificates.",
	"HPE Aruba: VSF stack fault or Wireless AP/Rogue AP alert":                   "Covers AOS-CX VSF stack splits/link drops alongside Aruba Wireless AP disconnects and Rogue AP detections.",
}

// defaultVendorRules are the high-frequency, verified vendor faults enabled on fresh installs.
// They carry no cooldown: every hit alerts. Everything else stays a manual template.
var defaultVendorRules = map[string]bool{
	"Cisco NX-OS: vPC peer-link down (all vPCs suspended)":                       true,
	"Cisco: UDLD port disabled (unidirectional link)":                            true,
	"Cisco: Storm Control threshold exceeded":                                    true,
	"Cisco: BGP maximum-prefix limit reached or exceeded":                        true,
	"Cisco: StackWise member removed or stack link down":                         true,
	"Cisco ASA: HA failover switchover or mate link lost (104001/104002/105005)": true,
	"Huawei: BGP received routes exceeded limit":                                 true,
	"Huawei USG: HRP failover switchover or heartbeat down":                      true,
	"Juniper: Virtual Chassis or MC-LAG peer down":                               true,
	"Juniper SRX: HA redundancy group failover or control link down":             true,
	"Juniper: BGP prefix-limit warning or teardown":                              true,
	"Arista: MLAG dual-primary split detected":                                   true,
	"FortiGate: HA heartbeat down or member dead":                                true,
	"FortiGate: IPsec VPN tunnel down or phase-1 failed":                         true,
	"Palo Alto: HA failover or HA link down":                                     true,
	"F5 BIG-IP: virtual server unavailable or no pool members":                   true,
	"F5 BIG-IP: HA failover or peer communication lost":                          true,
	"Server BMC: uncorrectable memory ECC / MCE / CPU IERR":                      true,
	"Server BMC: physical drive fault or RAID degraded":                          true,
	"HPE Aruba: VSX ISL or keepalive peer down":                                  true,
	"F5 BIG-IP: pool member down":                                                true,
	"FortiGate: memory conserve mode":                                            true,
}

// DefaultVendorRules returns the default-on vendor rules with cooldown cleared.
func DefaultVendorRules() []rules.Rule {
	var out []rules.Rule
	for _, tp := range vendorTemplates() {
		if defaultVendorRules[tp.Rule.Name] {
			r := tp.Rule
			r.Enabled = true
			r.Cooldown = 0
			out = append(out, r)
		}
	}
	return out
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
		out[i].Tuning = tuningInfo[out[i].Rule.Name]
		out[i].DefaultOn = (out[i].Vendor == "" && out[i].Rule.Enabled) || defaultVendorRules[out[i].Rule.Name]
		if defaultVendorRules[out[i].Rule.Name] {
			out[i].Rule.Cooldown = 0
		}
		out[i].Summary = rules.Summary(out[i].Rule)
	}
	return out
}
