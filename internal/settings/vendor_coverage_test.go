package settings

import (
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

// Per-case vendor-coverage regression: each vendor template's sample must still fire after changing the hostname, changing the source IP, and appending trailing fields;
// ordinary informational logs must not fire. Samples share a source with the templates, so changing a template sample fails here too, forcing a sync check.
type vendorCase struct {
	name   string
	sample string
}

var vendorCases = []vendorCase{
	{
		name:   `Cisco: rogue DHCP server (DHCP snooping)`,
		sample: `<189>Dec 10 10:00:00 sw1 123: %DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT: DHCP_SNOOPING drop message on untrusted port, message type: DHCPOFFER, MAC sourceaddress is 0000.1111.2222`,
	},
	{
		name:   `Cisco: invalid ARP dropped (dynamic ARP inspection)`,
		sample: `<188>Dec 10 10:00:00 sw1 123: %SW_DAI-4-DHCP_SNOOPING_DENY: 1 Invalid ARPs (Req) on Gi1/0/5, vlan 10.([0000.1111.2222/10.0.0.5/0000.0000.0000/10.0.0.1/10:00:00 UTC Thu Dec 10 2026])`,
	},
	{
		name:   `Cisco: native VLAN mismatch`,
		sample: `<188>Dec 10 10:00:00 sw1 123: %CDP-4-NATIVE_VLAN_MISMATCH: Native VLAN mismatch discovered on GigabitEthernet1/0/1 (1), with sw2 GigabitEthernet0/1 (10).`,
	},
	{
		name:   `Cisco: Root Guard blocking (possible unauthorized switch)`,
		sample: `<186>Dec 10 10:00:00 sw1 123: %SPANTREE-2-ROOTGUARD_BLOCK: Root guard blocking port GigabitEthernet1/0/1 on VLAN0010.`,
	},
	{
		name:   `Cisco: Loop Guard blocking (possible unidirectional link)`,
		sample: `<186>Dec 10 10:00:00 sw1 123: %SPANTREE-2-LOOPGUARD_BLOCK: Loop guard blocking port FastEthernet0/24 on VLAN0050.`,
	},
	{
		name:   `Cisco: EIGRP neighbor down`,
		sample: `<189>Dec 10 10:00:00 r1 123: %DUAL-5-NBRCHANGE: EIGRP-IPv4 100: Neighbor 10.0.0.2 (GigabitEthernet0/1) is down: holding time expired`,
	},
	{
		name:   `Huawei: LACP aggregation member down`,
		sample: `<189>Dec 10 10:00:00 ce6850 %%01LACP/4/LACP_STATE_DOWN(l): CID=0x804804, PortName=40GE1/0/3; The LACP state is down.`,
	},
	{
		name:   `H3C: IRF stack link down`,
		sample: `<187>Dec 10 10:00:00 H3C %%10STM/3/STM_LINK_DOWN: IRF port 2 went down.`,
	},
	{
		name:   `H3C: aggregation member port inactive`,
		sample: `<189>Dec 10 10:00:00 sw1 %%10LAGG/6/LAGG_INACTIVE_PHYSTATE: Member port GigabitEthernet1/0/1 of aggregation group BAGG1 changed to the inactive state, because the physical state of the port is down.`,
	},
	{
		name:   `H3C: BFD session UP to DOWN`,
		sample: `<189>Dec 10 10:00:00 sw1 %%10BFD/5/BFD_CHANGE_FSM: Sess[10.0.0.1/10.0.0.2,LD/RD:1/2,Interface:Vlan10,SessType:Ctrl,LinkType:INET], Ver:Ver1, Sta: UP->DOWN, Diag: 1 (Control Detection Time Expired)`,
	},
	{
		name:   `Ruijie: VSU stack topology reconvergence`,
		sample: `<189>Dec 10 10:00:00 rg-sw1 %VSU-5-RRP_TOPO_RECVG: Topology re-converged.`,
	},
	{
		name:   `Arista: MAC table hardware resources exhausted`,
		sample: `<187>Dec 10 10:00:00 eos1 %ETH---MACADDRBANKFULL: Unable to program learned dynamic host table entry for MAC address 001c.7300.0001 in VLAN 10 due to hardware resource exhaustion.`,
	},
	{
		name:   `Juniper: MPLS LSP down`,
		sample: `<189>Dec 10 10:00:00 mx1 rpd[2299]: RPD_MPLS_LSP_DOWN: MPLS LSP sheep1 down on`,
	},
	{
		name:   `Juniper: component offline (FRU offline)`,
		sample: `<188>Dec 10 10:00:00 mx1 chassisd[1000]: CHASSISD_FRU_OFFLINE_NOTICE: Taking SIB 0 offline: Reconnect`,
	},
	{
		name:   `Juniper: LDP neighbor or session down`,
		sample: `<189>Dec 10 10:00:00 mx1 rpd[2299]: RPD_LDP_NBRDOWN: LDP neighbor 10.0.0.2 (lo0.0) is down`,
	},
	{
		name:   `MikroTik: TLS certificate verification failure`,
		sample: `<27>Dec 10 10:00:00 MikroTik ssld,error ssl: name verification failed for: "10.0.0.10"`,
	},
	{
		name:   `F5 BIG-IP: pool member down`,
		sample: `<189>Dec 10 10:00:00 bigip1 notice mcpd[5418]: 01070638:5: Pool /Common/MyPool member /Common/pool_member_1:80 monitor status down.`,
	},
	{
		name:   `FortiGate: memory conserve mode`,
		sample: `<186>Dec 10 10:00:00 fgt1 date=2026-12-10 time=10:00:00 logid="0100022011" type="event" subtype="system" level="critical" vd="root" logdesc="Memory conserve mode entered" msg="Kernel enters memory conserve mode"`,
	},
	{
		name:   `FortiGate: IPS intrusion blocked`,
		sample: `<185>Dec 10 10:00:00 fgt1 date=2026-12-10 time=10:00:00 logid="0419016384" type="utm" subtype="ips" eventtype="signature" severity="medium" action="reset" srcip=172.16.1.2 dstip=89.238.73.97`,
	},
	{
		name:   `FortiGate: SSL VPN login failure`,
		sample: `<188>Dec 10 10:00:00 fgt1 date=2026-12-10 time=10:00:00 logid="0101039426" type="event" subtype="vpn" action="ssl-login-fail" user="bob" remip=203.0.113.10`,
	},
	{
		name:   `Cisco ASA: connection limit exceeded (201011)`,
		sample: `<187>Dec 10 10:00:00 asa1 %ASA-3-201011: Connection limit exceeded 5000/5000 for inbound packet from 10.0.0.5`,
	},
	{
		name:   `Cisco ASA: abnormal duplicate TCP SYN (419002)`,
		sample: `<188>Dec 10 10:00:00 asa1 %ASA-4-419002: Received duplicate TCP SYN from outside:203.0.113.5/12345 to dmz:198.51.100.10/80 with different initial sequence number`,
	},
	{
		name:   `Cisco ASA: SSL VPN tunnel setup failure (722046)`,
		sample: `<187>Dec 10 10:00:00 asa1 %ASA-3-722046: Group grp1 User alice IP 203.0.113.8 Session terminated: unable to establish tunnel`,
	},
	{
		name:   `Snort: high-priority intrusion alert (Priority 1)`,
		sample: `<186>Dec 10 10:00:00 snort1 [**] [1:1000001:0] "SERVER-OTHER Multiple products remote code execution" [**] [Classification: Attempted User Privilege Gain] [Priority: 1] 192.168.1.2:50284 -> 192.168.2.3:80`,
	},
	{
		name:   `SSL VPN: session or license limit reached`,
		sample: `<188>Dec 10 10:00:00 vpn1 sslvpn: SSLVPN concurrent session limit reached (max 2000)`,
	},
	{
		name:   `SSL VPN: authentication or handshake failure`,
		sample: `<188>Dec 10 10:00:00 vpn1 sslvpn: user alice auth failed, invalid certificate`,
	},
	{
		name:   `IDS / IPS: severe intrusion or attack blocked`,
		sample: `<186>Dec 10 10:00:00 ids1 ips: High severity SQL injection attack detected and blocked from 203.0.113.9`,
	},
	{
		name:   `Firewall / anti-DDoS: DDoS flood and mitigation`,
		sample: `<186>Dec 10 10:00:00 fw1 ddos: SYN flood attack detected on 198.51.100.10, traffic clean started`,
	},
	{
		name:   `Firewall / NAT: session table exceeded`,
		sample: `<187>Dec 10 10:00:00 fw1 nat: session table limit exceeded, dropping new flow`,
	},
	{
		name:   `Stack / MLAG member offline or split`,
		sample: `<186>Dec 10 10:00:00 sw1 stack: stack split detected, member 2 offline`,
	},
	{
		name:   `Port frame / CRC errors`,
		sample: `<188>Dec 10 10:00:00 sw1 ifnet: GigabitEthernet1/0/2 CRC error rate exceeded threshold`,
	},
	{
		name:   `Cisco NX-OS: vPC peer-link down (all vPCs suspended)`,
		sample: `<186>Dec 10 10:00:00 n9k-2 %VPC-2-VPC_SUSP_ALL_VPC: Peer-link going down, suspending all vPCs on secondary.`,
	},
	{
		name:   `Cisco NX-OS: vPC peer-keepalive receive failed`,
		sample: `<186>Dec 10 10:00:00 n9k-2 %VPC-2-PEER_KEEP_ALIVE_RECV_FAIL: In domain 1, VPC peer keep-alive receive has failed`,
	},
	{
		name:   `Cisco: UDLD port disabled (unidirectional link)`,
		sample: `<188>Dec 10 10:00:00 sw1 123: %UDLD-4-UDLD_PORT_DISABLED: UDLD disabled interface GigabitEthernet1/0/24, unidirectional link detected`,
	},
	{
		name:   `Cisco: Storm Control threshold exceeded`,
		sample: `<187>Dec 10 10:00:00 sw1 123: %STORM_CONTROL-3-SHUTDOWN: A packet storm was detected on Gi1/0/15. The interface has been disabled.`,
	},
	{
		name:   `Cisco: BGP maximum-prefix limit reached or exceeded`,
		sample: `<188>Dec 10 10:00:00 r1 123: %BGP-4-MAXPFX: Number of prefixes received from 198.51.100.1 (afi 0) reaches 8000, max 10000`,
	},
	{
		name:   `Cisco: StackWise member removed or stack link down`,
		sample: `<188>Dec 10 10:00:00 sw1 123: %STACKMGR-4-SWITCH_REMOVED: Switch 2 has been REMOVED from the stack`,
	},
	{
		name:   `Cisco: EtherChannel / LACP member suspended`,
		sample: `<189>Dec 10 10:00:00 sw1 123: %EC-5-L3DONTBNDL2: Gi1/0/10 suspended: LACP currently not enabled on the remote port.`,
	},
	{
		name:   `Cisco: CDP duplex mismatch`,
		sample: `<188>Dec 10 10:00:00 sw1 123: %CDP-4-DUPLEX_MISMATCH: duplex mismatch discovered on GigabitEthernet1/0/12 (not half duplex), with sw2 FastEthernet0/12 (half duplex).`,
	},
	{
		name:   `Huawei: BGP received routes exceeded limit`,
		sample: `<188>Dec 10 10:00:00 ce6850 %%01BGP/4/PREFIX_EXCEED(l)[33]:The number of routes received from peer 198.51.100.1 exceeded the threshold (8000/10000).`,
	},
	{
		name:   `Huawei: rogue DHCP server or invalid ARP dropped`,
		sample: `<188>Dec 10 10:00:00 s5735 %%01DHCP/4/SNOOPING_UNTRUSTED(l)[52]:DHCP reply packet dropped on untrusted port GigabitEthernet0/0/18 (SourceMac=0011-2233-4455, Vlan=10).`,
	},
	{
		name:   `Huawei: CPCAR control-plane drop rate exceeded`,
		sample: `<188>Dec 10 10:00:00 ce6850 %%01CPUDEFEND/4/CPCAR_DROP_MPU(l)[102]:Rate of packets to cpu exceeded the CPCAR limit on the MPU. (Protocol=arp-request, CIR/CBS=64/10000, ExceededPacketCount=3594)`,
	},
	{
		name:   `Huawei USG: HRP failover switchover or heartbeat down`,
		sample: `<187>Dec 10 10:00:00 usg6500 %%01HRP/3/HRP_STATE_CHANGE(l)[86]:HRP failover state changed from Standby to Active.`,
	},
	{
		name:   `Ruijie: RLDP loopback detected`,
		sample: `<188>Dec 10 10:00:00 rg-sw1 %RLDP-4-LOOP_DETECTED: Loopback detected on GigabitEthernet 0/12, port error-disabled.`,
	},
	{
		name:   `Ruijie: NFPP ARP or ICMP DoS attack detected`,
		sample: `<188>Dec 10 10:00:00 rg-sw1 %NFPP-4-ARP_DOS_DETECTED: ARP DoS attack detected from 0011.2233.4455 on GigabitEthernet 0/8 VLAN 10.`,
	},
	{
		name:   `Arista: MLAG dual-primary split detected`,
		sample: `<186>Dec 10 10:00:00 eos1 Mlag: %MLAG-4-DUAL_PRIMARY: MLAG dual-primary condition is detected`,
	},
	{
		name:   `Arista: MLAG port-channel inactive`,
		sample: `<188>Dec 10 10:00:00 eos1 Mlag: %MLAG-4-INTF_INACTIVE: MLAG 10 interface Port-Channel10 changed state to inactive`,
	},
	{
		name:   `Arista: BGP maximum-routes warning or exceeded`,
		sample: `<187>Dec 10 10:00:00 eos1 Bgp: %BGP-3-MAXROUTES_EXCEEDED: Peer 198.51.100.1 (VRF default) exceeded maximum-routes limit (10000)`,
	},
	{
		name:   `Arista: EOS agent process crashed (ProcMgr)`,
		sample: `<186>Dec 10 10:00:00 eos1 ProcMgr-worker: %PROCMGR-2-PROCESS_CRASHED: Agent 'Bgp' (PID 3412) crashed and will be restarted`,
	},
	{
		name:   `Arista: CoPP control-plane drops exceeded`,
		sample: `<188>Dec 10 10:00:00 eos1 Copp: %COPP-4-DROPS_EXCEEDED: Control-plane policer drops exceeded threshold in class copp-system-arp`,
	},
	{
		name:   `Juniper: BGP prefix-limit warning or teardown`,
		sample: `<187>Dec 10 10:00:00 mx1 rpd[2299]: BGP_PREFIX_LIMIT_EXCEEDED: 198.51.100.1 (External AS 65002): Configured maximum prefix-limit(10000) exceeded for inet-unicast nlri: 10001 prefixes (teardown)`,
	},
	{
		name:   `Juniper: Virtual Chassis or MC-LAG peer down`,
		sample: `<186>Dec 10 10:00:00 ex4300 vccpd[1800]: VCCPD_MEMBER_DOWN: Virtual Chassis stack member 2 went down / offline`,
	},
	{
		name:   `Juniper: KRT routing queue retries (PFE sync stall)`,
		sample: `<187>Dec 10 10:00:00 mx1 rpd[2299]: RPD_KRT_Q_RETRIES: Kernel routing table queue retries exceeded for 10.10.0.0/16`,
	},
	{
		name:   `Juniper: LACP member detached from bundle`,
		sample: `<188>Dec 10 10:00:00 qfx1 lacpd[1400]: LACP_INTF_MUX_STATE_CHANGED: xe-0/0/2: LACP mux state changed from COLLECTING_DISTRIBUTING to DETACHED on bundle ae0`,
	},
	{
		name:   `Juniper SRX: HA redundancy group failover or control link down`,
		sample: `<186>Dec 10 10:00:00 srx1 jsrp[2300]: JSRP_RG_STATE_CHANGE: Redundancy group 1 failover state changed from secondary to primary on node1`,
	},
	{
		name:   `MikroTik: rogue DHCP server detected`,
		sample: `<188>Dec 10 10:00:00 MikroTik dhcp,warning dhcp alert on bridge1: discovered unknown dhcp server, mac 00:11:22:33:44:55, ip 10.1.1.254`,
	},
	{
		name:   `HPE Aruba: VSX ISL or keepalive peer down`,
		sample: `<186>Dec 10 10:00:00 cx8325 vsx-syncd[1300]: VSX ISL port lag256 is down`,
	},
	{
		name:   `HPE Aruba: loop-protect or excessive broadcasts`,
		sample: `<188>Dec 10 10:00:00 aruba1 FFI: port 24-Excessive Broadcasts`,
	},
	{
		name:   `FortiGate: HA heartbeat down or member dead`,
		sample: `<186>Dec 10 10:00:00 fgt1 date=2026-12-10 time=10:00:00 devname="fgt1" logid="0108037901" type="event" subtype="ha" level="critical" vd="root" logdesc="Heartbeat device interface down" msg="Heartbeat device(interface) down" ha_role="primary" devintfname="port5"`,
	},
	{
		name:   `FortiGate: WAN link-monitor dead or SD-WAN SLA failed`,
		sample: `<188>Dec 10 10:00:00 fgt1 date=2026-12-10 time=10:00:00 devname="fgt1" logid="0100022921" type="event" subtype="system" level="warning" vd="root" logdesc="Routing information changed" name="isp1-sla" interface="wan1" status="down" msg="Link monitor: Interface wan1 was turned down"`,
	},
	{
		name:   `FortiGate: IPsec VPN tunnel down or phase-1 failed`,
		sample: `<187>Dec 10 10:00:00 fgt1 date=2026-12-10 time=10:00:00 devname="fgt1" logid="0101037138" type="event" subtype="vpn" level="notice" vd="root" action="tunnel-down" remip=203.0.113.20 vpntunnel="site-dc2" msg="IPsec tunnel site-dc2 went down"`,
	},
	{
		name:   `Palo Alto: HA failover or HA link down`,
		sample: `<186>Dec 10 10:00:00 pa1 1,2026/12/10 10:00:00,001801001234,SYSTEM,ha,0,2026/12/10 10:00:00,,state-change,,0,0,general,critical,"HA Group 1: state changed from active to passive"`,
	},
	{
		name:   `Palo Alto: high/critical Threat or Flood blocked`,
		sample: `<186>Dec 10 10:00:00 pa1 1,2026/12/10 10:00:00,001801001234,THREAT,vulnerability,0,2026/12/10 10:00:00,203.0.113.9,198.51.100.10,threat-exploit,reset-both,critical,"IPS vulnerability exploit detected and blocked"`,
	},
	{
		name:   `Palo Alto: GlobalProtect VPN login failure`,
		sample: `<188>Dec 10 10:00:00 pa1 1,2026/12/10 10:00:00,001801001234,GLOBALPROTECT,portal-auth,0,2026/12/10 10:00:00,,portal-auth,bob,203.0.113.10,failure,"GlobalProtect authentication failed: Invalid username or password"`,
	},
	{
		name:   `Server BMC: uncorrectable memory ECC / MCE / CPU IERR`,
		sample: `<186>Dec 10 10:00:00 srv1-idrac MEM0001: Multi-bit memory errors detected on memory device at location A1.`,
	},
	{
		name:   `Server BMC: physical drive fault or RAID degraded`,
		sample: `<186>Dec 10 10:00:00 srv1-idrac PDR1001: Fault detected on drive 0 in disk drive bay 1.`,
	},
	{
		name:   `Server BMC: chassis intrusion or board battery fault`,
		sample: `<188>Dec 10 10:00:00 srv1-idrac BAT0002: The system board battery has failed or needs replacement.`,
	},
	{
		name:   `F5 BIG-IP: virtual server unavailable or no pool members`,
		sample: `<187>Dec 10 10:00:00 f5-lb1 notice mcpd[5418]: 01071682:5: SNMP_TRAP: Virtual /Common/vs_https has become unavailable`,
	},
	{
		name:   `F5 BIG-IP: HA failover or peer communication lost`,
		sample: `<189>Dec 10 10:00:00 f5-lb1 notice sod[5120]: 010c0053:5: Active for traffic group /Common/traffic-group-1 (HA failover).`,
	},
	{
		name:   `F5 BIG-IP: SNAT port exhaustion`,
		sample: `<187>Dec 10 10:00:00 f5-lb1 err tmm[6100]: 01010201:2: Inet port exhaustion on 10.1.1.10 to 10.2.2.20:443 (proto 6).`,
	},
	{
		name:   `HPE Aruba: VSF stack fault or Wireless AP/Rogue AP alert`,
		sample: `<186>Dec 10 10:00:00 aruba1 hpe-vsfd[1350]: VSF stack split detected, member 2 offline`,
	},
	{
		name:   `Cisco ASA: HA failover switchover or mate link lost (104001/104002/105005)`,
		sample: `<185>Dec 10 10:00:00 asa1 %ASA-1-104001: (Secondary) Switching to ACTIVE - Failover state check.`,
	},
	{
		name:   `Cisco ASA: AAA authentication rejected (113005/113015)`,
		sample: `<190>Dec 10 10:00:00 asa1 %ASA-6-113015: AAA user authentication Rejected : reason = User was not found : local database : user = admin : user IP = 203.0.113.8`,
	},
}

func fireCount(t *testing.T, r rules.Rule, line, src string) int {
	t.Helper()
	r.Enabled = true
	e := rules.NewEngine()
	if err := e.Load([]rules.Rule{r}); err != nil {
		t.Fatalf("%s: %v", r.Name, err)
	}
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	n := r.Count
	if n < 1 {
		n = 1
	}
	fired := 0
	for i := 0; i < n; i++ {
		m := syslog.Parse(line, src, base.Add(time.Duration(i)*time.Second))
		m.Received = base.Add(time.Duration(i) * time.Second)
		fired += len(e.Process(m))
	}
	return fired
}

func TestVendorCoverageCases(t *testing.T) {
	byName := map[string]Template{}
	for _, tp := range Templates() {
		if tp.Vendor == "" {
			continue
		}
		byName[tp.Rule.Name] = tp
	}
	if len(vendorCases) != len(byName) {
		t.Fatalf("got %d cases and %d vendor templates: new templates must add a case", len(vendorCases), len(byName))
	}
	for _, c := range vendorCases {
		tp, ok := byName[c.name]
		if !ok {
			t.Fatalf("case %q has no matching template", c.name)
		}
		t.Run(c.name, func(t *testing.T) {
			if fireCount(t, tp.Rule, c.sample, "10.0.0.1") == 0 {
				t.Errorf("sample did not fire: %s", c.sample)
			}
			if fireCount(t, tp.Rule, c.sample+" (via relay-2)", "192.0.2.9") == 0 {
				t.Errorf("did not fire after changing source/appending trailing fields: %s", c.sample)
			}
			benign := "<190>Dec 10 10:00:00 sw1: routine status ok, all links normal"
			if fireCount(t, tp.Rule, benign, "10.0.0.1") != 0 {
				t.Errorf("ordinary informational log falsely fired")
			}
			if tp.Desc == "" || tp.Tuning == "" || tp.Summary == "" {
				t.Errorf("description/tuning/rule summary missing")
			}
			if len(tp.Source) < 12 || tp.Source[:8] != "https://" {
				t.Errorf("missing source link: %q", tp.Source)
			}
		})
	}
}
