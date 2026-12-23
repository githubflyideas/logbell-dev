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
		name:   `A10: SLB backend node down`,
		sample: `<188>Dec 10 10:00:00 a10-lb1 a10logd: [SLB] Server 10.1.2.3 port 80 is down, health check fail`,
	},
	{
		name:   `A10: virtual service (VIP) unavailable`,
		sample: `<187>Dec 10 10:00:00 a10-lb1 a10logd: [SLB] Virtual server vip-web is unavailable`,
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
