package syslog

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// Event is one entry in the event catalog: users tick it from a dropdown in a rule instead of writing their own regex.
type Event struct {
	ID       string `json:"id"`
	Group    string `json:"group"`
	Name     string `json:"name"`
	Hint     string `json:"hint,omitempty"`     // recognition notes
	Keywords string `json:"keywords,omitempty"` // actual matching keywords / rule basis, shown to the user as-is
	// Unverified marks an event checked only against lines we wrote, with no vendor sample or real device log yet.
	// Its logs are shown as the lightest entries until real logs confirm the pattern.
	Unverified bool `json:"unverified,omitempty"`
	match      func(*Message) bool
}

// Group order is the display order on the web page.
var EventGroups = []string{"Network devices", "Routing protocols", "Security gateways / VPN / load balancing", "Device hardware and environment", "Security and configuration"}

// rx compiles an event regex. Logs are lowercased before matching (see classify), so patterns are lowercased too and need no (?i):
// Go case-insensitive matching folds every character and used to dominate parse time. Patterns must not use uppercase escapes such as \S \D \W.
func rx(p string) *Re { return newRe(strings.ToLower(p)) }

// text matches "module + event name + body", avoiding interference from time and hostname.
func text(re *Re) func(*Message) bool {
	return func(m *Message) bool { return re.MatchString(m.low) }
}

func textNot(re, not *Re) func(*Message) bool {
	return func(m *Message) bool {
		return re.MatchString(m.low) && !not.MatchString(m.low)
	}
}

// reTarget extracts the target state of a state transition: "from Established to Idle", "changed state to down", "has entered the DOWN state".
var reTarget = rx(`\bto (?:the )?\(?([a-z0-9]+)\)?|entered the ([a-z0-9]+) state|new state:? ?([a-z0-9]+)|state:? ?([a-z0-9]+)$`)

// knownStates lists the neighbor states each protocol can show. Only these words count; e.g. peer in "connected to peer" is not a target state.
var knownStates = set("idle", "active", "connect", "opensent", "openconfirm", "established", "down", "up",
	"init", "initializing", "attempt", "2way", "exstart", "exchange", "loading", "full")

// target returns the first known state word. First, not last:
// trailing notes after a transition ("... to down, reason: changed to standby") must not change the direction.
func target(s string) string {
	for _, g := range reTarget.FindAllStringSubmatch(s, -1) {
		for _, x := range g[1:] {
			if knownStates[x] {
				return x
			}
		}
	}
	return ""
}

// proto classifies routing-protocol neighbor events: by target state when there is a transition, otherwise by keyword.
func proto(name *Re, downT, upT map[string]bool, downW, upW *Re, wantDown bool) func(*Message) bool {
	return func(m *Message) bool {
		s := m.low
		if !name.MatchString(s) {
			return false
		}
		if t := target(m.lowMsg); downT[t] || upT[t] {
			return downT[t] == wantDown
		}
		if wantDown {
			return downW.MatchString(s) && !upW.MatchString(s)
		}
		return upW.MatchString(s) && !downW.MatchString(s)
	}
}

func set(w ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range w {
		m[x] = true
	}
	return m
}

var (
	reBGP              = rx(`\bbgp\b|BGP_|bgp_`)
	reOSPF             = rx(`\bospf(v3)?\b|OSPF_|ospf_|OSPF-`)
	reISIS             = rx(`\bis-?is\b|\bisis\b|ISIS_|ISIS-`)
	bgpDownT, bgpUpT   = set("idle", "active", "connect", "down", "opensent", "openconfirm"), set("established", "up")
	ospfDownT, ospfUpT = set("down", "init", "attempt"), set("full")
	isisDownT, isisUpT = set("down", "init", "initializing"), set("up")
	reNbrDownW         = rx(`\bdown\b|\bidle\b|notification|reset|closed|hold.?timer|dead.?timer|lost|kill.?nbr|expired`)
	reNbrUpW           = rx(`\bup\b|\bestablished\b|\bfull\b`)
)

var (
	reLinkCtx   = rx(`\b(link|line ?protocol|interface|port|physical|phy|lineproto|updown|link_state|if_?down|if_?up|SNMP_TRAP_LINK|carrier)\b`)
	reNotPort   = rx(`bgp|ospf|isis|is-is|vrrp|hsrp|ldp|bfd|server |backend`)
	reAdminDown = rx(`administratively down|admin(istrative)? ?down|shutdown by (admin|user)`)
)

var (
	reBFDDown   = rx(`\bbfd\b.*(down|admindown|fail)`)
	reBFDToDown = rx(`\bbfd\b.*\bup(?: ?-+> ?| to )down\b`)
	reUpWord    = rx(`\bup\b`)
)

// reRecovery recognizes "fault cleared" messages (cleared, recovered, resumed, returned to normal, ...).
// [^a-z0-9] on both sides instead of \b: underscores in vendor mnemonics (FAN_ALARM_CLEAR) are word characters, so \b would fail.
var reRecovery = rx(`(^|[^a-z0-9])(clear(ed)?|recover(s|ed|y|ing)?|resum(e|ed)|restor(e|ed|ation)|returned to normal|back to normal)([^a-z0-9]|$)|alarm (is |was )?(removed|released)`)

// levelEvent marks events that only look at the syslog severity.
var levelEvent = set("emergency", "crit_or_above", "error_or_above")

// faultEvent marks "something went wrong" events; recovery messages must not trigger them again.
var faultEvent = set("port_down", "port_errdisable", "optic_alarm", "loop", "table_full", "arp_conflict",
	"fan_fail", "power_fail", "temp_high", "cpu_high", "mem_high", "ups_battery", "poe_fault",
	"a10_slb_down", "a10_vip_down", "ids_attack", "ddos_flood", "fw_session_full", "stack_split", "port_crc_error",
	"hw_fault", "port_flap", "buffer_drop", "chip_fault")

// reRelayDenied: Postfix "Relay access denied" is relay rejection, not a login failure.
var reRelayDenied = rx(`relay access denied`)

var reNegated = rx(`\b(not|never|no longer) (in )?(down|up)\b`)

func portState(want string) func(*Message) bool {
	return func(m *Message) bool {
		if m.Fields["state"] != want {
			return false
		}
		s := m.low
		if !reLinkCtx.MatchString(s) && m.Fields["interface"] == "" {
			return false
		}
		if reNotPort.MatchString(s) {
			return false // protocol neighbors and load-balancer backends have their own events
		}
		if reNegated.MatchString(s) {
			return false // "is not down": a negated sentence is not a state change
		}
		return want != "down" || !reAdminDown.MatchString(s)
	}
}

// Catalog is the built-in event catalog, focused on network and security devices: switches, routers, firewalls, IDS/IPS, load balancers, VPNs.
var Catalog = []Event{
	// ---------- Network devices ----------
	{ID: "port_down", Group: "Network devices", Name: "Port down",
		Hint:     "Port or link state changed to down (administrative shutdown excluded)",
		Keywords: "Extracted state=down with link / line protocol / interface / port / link_state (BGP, OSPF, VRRP and administratively down excluded)",
		match:    portState("down")},
	{ID: "port_up", Group: "Network devices", Name: "Port up",
		Hint:     "Port or link state changed to up",
		Keywords: "Extracted state=up with link / line protocol / interface / port / link_state",
		match:    portState("up")},
	{ID: "port_admin_down", Group: "Network devices", Name: "Port shut down by administrator",
		Hint:     "administratively down / shutdown",
		Keywords: "administratively down / admin down / shutdown by admin",
		match:    text(reAdminDown)},
	{ID: "port_errdisable", Group: "Network devices", Name: "Port error-disabled (err-disable)",
		Hint:     "Port disabled by err-disable, port security, BPDU guard or similar",
		Keywords: "err-disable / errdisable / bpdu guard / psecure violation / port-security violation / loopback detect",
		match:    text(rx(`err-?disabl|errdisable|error-?down|errordown|bpdu ?guard|psecure.?violation|port.?security.*violation|loopback.?detect.*(shut|block)`))},
	{ID: "port_flap", Group: "Network devices", Name: "Port flapping",
		Hint:     "Port goes up and down repeatedly (link flapping)",
		Keywords: "link flap / flapping detected on interface",
		match:    text(rx(`link.?flap|flapping (was )?detected on`))},
	{ID: "port_speed_change", Group: "Network devices", Name: "Port speed or duplex change",
		Hint:     "Speed or duplex negotiation changed or mismatched",
		Keywords: "duplex mismatch / duplex changed/half / speed changed/negotiate/degrade",
		match:    text(rx(`duplex mismatch|duplex.*(changed|half)|speed.*(changed|negotiat|degrad)`))},
	{ID: "port_crc_error", Group: "Network devices", Name: "Port frame or CRC errors",
		Hint:     "Physical link frame errors and CRC/FCS check failures",
		Keywords: "crc / fcs / input errors / output errors / symbol error / frame error",
		match:    text(rx(`(crc|fcs|input errors|output errors|symbol error|frame error).*(exceed|high|threshold|rising)|(\bcrc\b|\bfcs\b) errors? [1-9]`))},
	{ID: "optic_alarm", Group: "Network devices", Name: "Optical module fault",
		Hint:     "Optical power too high or low, module removed, DDM alarm",
		Keywords: "(transceiver|sfp|qsfp|optical|rx power|tx power|ddm|dom) + (low|high|alarm|warn|incompatible|absent)",
		match:    text(rx(`(transceiver|sfp|qsfp|optical|optic|\brx ?power|\btx ?power|ddm|dom\b).*(low|high|alarm|warn|remov|abnormal|fault|invalid|unsupported|not.?compatible|incompatible|not.?supported|absent|i/o fail)|unsupported (transceiver|sfp|qsfp|optic)`))},
	{ID: "stp_change", Group: "Network devices", Name: "Spanning tree topology change",
		Hint:     "STP / MSTP / RSTP topology or root bridge change",
		Keywords: "spanning-tree / stp / mstp / rstp / tcn / topology change / root bridge change",
		match:    text(rx(`(spanning.?tree|\bstp\b|\bmstp\b|\brstp\b|\bmstp?\b|tcn\b|topology.?change|root.?(bridge|port).*(change|new))`))},
	{ID: "loop", Group: "Network devices", Name: "Loop, broadcast storm or MAC flapping",
		Hint:     "loop detect, MAC flapping, storm control",
		Keywords: "loop detect / host is flapping / mac flap / mac move / storm / excessive broadcast",
		match:    text(rx(`loop.?(detect|protect|guard)|loop.?back detected|loopback exists|loops? (was|were) detected|mac.?(address)?.?(flap|move)|macflap|host .* is flapping|storm|excessive broadcast`))},
	{ID: "stack_split", Group: "Network devices", Name: "Stack or MLAG member offline or split",
		Hint:     "Stack, IRF, VSS or MLAG member fault or dual-active split",
		Keywords: "(stack|irf|vss|mlag|m-lag|css) + (split|down|offline|leave|fail)",
		match: textNot(rx(`(stack|vss|mlag|m-lag|mc-?lag|css).*(split|down|offline|leave|fail|error)|irf.*(split|offline|leave)|multi-active|dual-primary|mad.?detect|irf port.*(link error|cannot be stacked)|vccpd_protocol_adjdown|virtual chassis adjacency down`),
			rx(`insufficient|resources? not enough`))}, // "failed to add the MAC address ... insufficient hardware resources" is a resource shortage
	{ID: "ha_switch", Group: "Network devices", Name: "Active/standby switchover (VRRP / HSRP / HA)",
		Hint:     "VRRP, HSRP, firewall or load balancer HA state change",
		Keywords: "(vrrp|hsrp|glbp|ha|failover|redundancy|stack) + (master|backup|active|standby|switch|failover)",
		match:    text(rx(`(vrrp|hsrp|\bglbp\b|\bha\b|failover|redundan|stack).*(master|backup|active|standby|state|switch|failover|change)|hrp.*core state changed`))},
	{ID: "arp_conflict", Group: "Network devices", Name: "IP address conflict",
		Hint:     "duplicate address / IP conflict",
		Keywords: "duplicate ip / duplicate address / ip conflict / address conflict / dupaddr",
		match:    text(rx(`duplicate (ip|address)|ip.?(address)?.?conflict|address conflict|dupaddr|dup_src_ip`))},
	{ID: "table_full", Group: "Network devices", Name: "Forwarding table full (ARP / MAC / route / TCAM)",
		Hint:     "ARP, MAC, FIB, routing table or TCAM hardware entries exhausted",
		Keywords: "(arp|mac|fib|route|routing|tcam|hardware) + (table|resource|entries) + (full|exhaust|exceed|limit)",
		match:    text(rx(`(arp|mac|fib|route|routing|tcam|hardware).*(table|resource|entries).*(full|exhaust|exceed|limit)|table full, dropping packet|resources? (are )?used up|free resource decreased to or below severe|capacity-\d-utilization_high|mac address table utilization is currently at`))},
	{ID: "poe_fault", Group: "Network devices", Name: "PoE power fault",
		Hint:     "PoE overload or power supply failure",
		Keywords: "poe + (fault|fail|overload|denied|exceed|insufficient|error) / ilpower + (fault|deny|port_err|imax)",
		match:    text(rx(`\bpoe\b.*(fault|fail|overload|denied|exceed|insufficient|error)|ilpower.*(fault|den(?:y|ied)|port_err|imax|error)`))},

	// ---------- Routing protocols ----------
	{ID: "bgp_down", Group: "Routing protocols", Name: "BGP neighbor down",
		Hint:     "BGP neighbor changed to Idle / Active / Down, Notification received or Hold Timer expired",
		Keywords: "bgp + target state (idle/active/connect/down) or down/notification/reset/hold timer/expired",
		match:    proto(reBGP, bgpDownT, bgpUpT, reNbrDownW, reNbrUpW, true)},
	{ID: "bgp_up", Group: "Routing protocols", Name: "BGP neighbor established",
		Hint:     "BGP neighbor changed to Established / Up",
		Keywords: "bgp + target state (established/up) or established/up",
		match:    proto(reBGP, bgpDownT, bgpUpT, reNbrDownW, reNbrUpW, false)},
	{ID: "ospf_down", Group: "Routing protocols", Name: "OSPF neighbor down",
		Hint:     "OSPF neighbor changed to Down / Init or Dead Timer expired",
		Keywords: "ospf + target state (down/init/attempt) or down/dead timer/expired",
		match:    proto(reOSPF, ospfDownT, ospfUpT, reNbrDownW, reNbrUpW, true)},
	{ID: "ospf_up", Group: "Routing protocols", Name: "OSPF neighbor established",
		Hint:     "OSPF neighbor reached Full",
		Keywords: "ospf + target state (full) or full/up",
		match:    proto(reOSPF, ospfDownT, ospfUpT, reNbrDownW, reNbrUpW, false)},
	{ID: "isis_down", Group: "Routing protocols", Name: "IS-IS neighbor down",
		Hint:     "IS-IS adjacency changed to Down / Init",
		Keywords: "is-is / isis + target state (down/init/initializing) or down/lost/expired",
		match:    proto(reISIS, isisDownT, isisUpT, reNbrDownW, reNbrUpW, true)},
	{ID: "isis_up", Group: "Routing protocols", Name: "IS-IS neighbor established",
		Hint:     "IS-IS adjacency reached Up",
		Keywords: "is-is / isis + target state (up) or up",
		match:    proto(reISIS, isisDownT, isisUpT, reNbrDownW, reNbrUpW, false)},
	{ID: "bfd_down", Group: "Routing protocols", Name: "BFD session down",
		Hint:     "BFD detection timeout or session changed from UP to DOWN",
		Keywords: "bfd + (up->down / down / admindown / fail)",
		match: func(m *Message) bool {
			if reBFDToDown.MatchString(m.low) {
				return true // H3C: Sta: UP->DOWN, where up in the sentence is the pre-transition state
			}
			return reBFDDown.MatchString(m.low) && !reUpWord.MatchString(m.low)
		}},
	{ID: "ldp_down", Group: "Routing protocols", Name: "LDP / MPLS session down",
		Hint:     "LDP, MPLS or RSVP session or LSP down",
		Keywords: "(ldp|mpls|rsvp) + (down|lost|closed), up excluded",
		match:    textNot(rx(`(^|[^a-z0-9])(ldp|mpls|rsvp)([^a-z0-9]|$).*(down|lost|closed)`), rx(`\bup\b`))},
	{ID: "vpn_down", Group: "Routing protocols", Name: "VPN / IPsec tunnel down",
		Hint:     "IPsec, GRE or IKE tunnel down",
		Keywords: "(ipsec|ike|isakmp|gre|tunnel|vpn) + (down|lost|disconnect) / IPsec or IKE SA deleted, expired or terminated / negotiation failed",
		// Only a tunnel or its security association going away counts. A bare "fail" or "delete" next to "vpn" is mostly
		// configuration (H3C SSLVPN "Failed to create shortcut", "Deleted URL item"), and "VPN name"/"VPN instance" is a routing table label.
		match: textNot(rx(`(ipsec|\bike\b|isakmp|\bgre\b|tunnel|\bvpn\b).*(\bdown\b|\blost\b|disconnect)|(ipsec|\bike\b|isakmp).*\bsa\b.*(delet|expir|terminat)|(ipsec|\bike\b|isakmp|ikev2).*negotiat.*(fail|abort)`),
			rx(`\bup\b|establish|capwap|vpn.?(name|instance)|failed to (create|configure|set|delete|enable|disable|add|apply|assign|modify)`))},

	// ---------- Security gateways / VPN / load balancing ----------
	{ID: "a10_slb_down", Group: "Security gateways / VPN / load balancing", Name: "Load balancer backend node down (A10 / SLB)",
		Hint:     "Real server or service group member failed health checks on A10 ACOS or another load balancer",
		Keywords: "(slb|a10|real server|service group|pool|member) + (down|disable|health check fail|unreachable)",
		match:    text(rx(`(slb|a10|real.?server|service.?group|backend.?server).*(down|disable|health.?check.*fail|unreachable)`))},
	{ID: "a10_vip_down", Group: "Security gateways / VPN / load balancing", Name: "Load balancer virtual service (VIP) unavailable",
		Hint:     "All backends of a virtual server are unavailable or the service is down",
		Keywords: "(virtual server|vip|vserver) + (down|unavailable|out of service)",
		match:    text(rx(`(virtual.?server|\bvip\b|\bvserver\b).*(down|unavailable|out of service)`))},
	{ID: "sslvpn_limit", Group: "Security gateways / VPN / load balancing", Name: "SSL VPN session or license limit reached",
		Hint:     "Online users or concurrent connections reached the licensed limit",
		Keywords: "(sslvpn|ssl vpn|anyconnect|sangfor) + (session|user|license|concurrent) + (limit|full|max|exceed|reach)",
		match:    text(rx(`(ssl.?vpn|sslvpn|anyconnect|sangfor).*(session|user|license|concurrent).*(limit|full|max|exceed|reach)`))},
	{ID: "sslvpn_auth_fail", Group: "Security gateways / VPN / load balancing", Name: "SSL VPN authentication or handshake failure",
		Hint:     "SSL VPN user authentication, certificate check or handshake failed",
		Keywords: "(sslvpn|ssl vpn|anyconnect) + (auth|login|cert|handshake) + (fail|error|denied|invalid|reject)",
		match:    text(rx(`(ssl.?vpn|sslvpn|anyconnect).*(auth|login|cert|handshake).*(fail|error|denied|invalid|reject)`))},
	{ID: "ids_attack", Group: "Security gateways / VPN / load balancing", Name: "IDS / IPS intrusion detected or blocked",
		Hint:     "IDS, IPS or WAF reports exploitation, injection, scanning or a blocked attack",
		Keywords: "(ids|ips|intrusion|waf|threat|exploit|sql injection|xss) + (alert|detect|block|drop|attack|critical|high)",
		match:    text(rx(`(ids|ips|intrusion|waf|threat|exploit|sql.?injection|xss|command.?injection|vulnerability).*(alert|detect|block|drop|attack|critical|high)|^atk atk_`))},
	{ID: "ddos_flood", Group: "Security gateways / VPN / load balancing", Name: "DDoS or flood attack and mitigation",
		Hint:     "SYN/UDP/HTTP flood detected, or blackhole or scrubbing triggered",
		Keywords: "(ddos|syn flood|udp flood|icmp flood|http flood|traffic clean|blackhole) + (attack|detect|trigger|mitigat)",
		match:    text(rx(`(ddos|syn.?flood|udp.?flood|icmp.?flood|http.?flood|traffic.?clean|blackhole).*(attack|detect|trigger|start|mitigat)`))},
	{ID: "fw_session_full", Group: "Security gateways / VPN / load balancing", Name: "Firewall / NAT session table exceeded",
		Hint:     "Firewall, NAT pool or connection table full, causing packet loss",
		Keywords: "(firewall|nat|session|flow) + (table|pool|entries|limit) + (full|exhaust|exceed|drop)",
		match:    text(rx(`(firewall|nat|session|flow).*(table|pool|entries|limit).*(full|exhaust|exceed|drop)`))},

	// ---------- Device hardware and environment ----------
	{ID: "reboot", Group: "Device hardware and environment", Name: "Device restart",
		Hint:     "reload, reboot, cold or warm start, system restart",
		Keywords: "reload / reboot / restart system/device/switch / cold start / warm start / SYS-5-RESTART",
		match:    text(rx(`\breload(ed|ing)?\b|reboot|restart(ed|ing)? (the )?(system|device|switch)|cold ?start|warm ?start|system (is )?(starting|started|booted)|SYS-5-RESTART`))},
	{ID: "cpu_high", Group: "Device hardware and environment", Name: "High CPU usage",
		Hint:     "CPU overload or a process holding the CPU (CPUHOG)",
		Keywords: "cpuhog / cpu usage alarm / (cpu|processor) + (high|exceed|threshold|overload|rising|busy)",
		match:    text(rx(`cpuhog|cpu.?hog|cpu usage is in (minor|major|severe|critical) alarm|(\bcpu\b|processor).*(high|exceed|threshold|overload|rising|busy)`))},
	{ID: "mem_high", Group: "Device hardware and environment", Name: "High memory usage",
		Hint:     "Low free memory, usage above threshold or allocation failure",
		Keywords: "(memory|mem) + (high|exceed|threshold|low|insufficient|exhaust|fail alloc) / malloc fail",
		match:    text(rx(`(\bmemory\b|\bmem\b).*(high|exceed|threshold|low|insufficient|exhaust|fail.*alloc)|low_mem|insufficient.*memory|malloc ?fail`))},
	{ID: "temp_high", Group: "Device hardware and environment", Name: "High temperature",
		Hint:     "Board or chassis temperature above the alarm threshold",
		Keywords: "(temperature|temp|thermal) + (abnormal|high|exceed|critical|over|warn|alarm|shutdown)",
		match:    text(rx(`(temperature|\btemp\b|thermal).*(abnormal|high|exceed|critical|over|warn|alarm|shutdown)|temperature above threshold`))},
	{ID: "fan_fail", Group: "Device hardware and environment", Name: "Fan failure",
		Hint:     "Fan stopped, abnormal speed or removed",
		Keywords: "fan + (fail|fault|abnormal|absent|remov|stop|speed low|error)",
		match:    text(rx(`(\bfan\b).*(fail|fault|abnormal|absent|remov|stop|speed.*low|error)`))},
	{ID: "power_fail", Group: "Device hardware and environment", Name: "Power supply failure",
		Hint:     "Power module lost, failed or redundancy lost",
		Keywords: "dying gasp / power failure / PS_FAIL / (power supply|psu|pwr|power module) + (fail|fault|absent|lost)",
		match:    text(rx(`dying ?gasp|power failure|(power ?supply|\bpsu\b|\bpwr\b|\bpower\b.*module|\bpower \d+\b).*(fail|invalid|fault|abnormal|absent|remov|lost|off|redundan.*lost|error)|PS_FAIL`))},
	{ID: "hw_fault", Group: "Device hardware and environment", Name: "Board or hardware fault",
		Hint:     "Board, subcard or supervisor fault, voltage alarm, hardware removed or incompatible software version",
		Keywords: "(board|subcard|card|chassis|slot|mpu) + (fault|fatal|failed|removed|alarm occurred) / voltage alarm / version incompatible",
		// Configuration failures carry a "-Slot=2;" header or name a slot too ("Failed to enable local proxy ARP"); they are not hardware faults.
		match: textNot(rx(`(board|subcard|sub-card|\bcard\b|chassis|\bslot\b|\bmpu\b|cf card).*(fault|fatal|alarm occurred|\bremoved\b|failed\b|incompatible)|voltage.*(alarm|exceed|abnormal|fell below)|power monitor unit.*(fail|absent)|chip test failed`),
			rx(`failed to (configure|enable|disable|add|delete|create|set|apply|assign|modify|issue)|insufficient|resources? not enough|kernel event`))},
	{ID: "chip_fault", Group: "Device hardware and environment", Name: "Forwarding chip fault (unverified on hardware)", Unverified: true,
		Hint:     "Forwarding chip, ASIC, NP, PFE or SerDes fault, parity or ECC error. Vendor manuals give no sample, so the rule follows common wording; matches are shown as minor until real device logs confirm it",
		Keywords: "(chip|asic|np|pfe|forwarding engine|packet processor|serdes) + (fail|fault|error|abnormal|not respond|hang|stuck|dead) / parity error / ecc error",
		match: textNot(rx(`(\bchip|\basic|\bnp\b|\bpfe\b|forwarding engine|packet processor|serdes).*(fail|fault|error|abnormal|not respond|hang|stuck|dead)|parity error|\becc\b.*error`),
			rx(`failed to (configure|enable|disable|add|delete|create|set|apply|assign|modify|issue)|insufficient|resources? not enough|chip test failed|temperature`))},
	{ID: "buffer_drop", Group: "Device hardware and environment", Name: "Buffer shortage or buffer drops",
		Hint:     "Forwarding buffer congested or exhausted, or packet buffer (MBUF) allocation failed or corrupted",
		Keywords: "ingress/egress buffer + drop/discard / buffer congestion / buffer (full|exhaust|insufficient) / mbuf + (fail|insufficient|repeated release|step on memory)",
		match: text(rx(`(ingress|egress|packet|forwarding|board|chip|port|queue) buffer.*(drop|discard|full|exhaust|insufficient|overflow)|dropped in the (ingress|egress) buffer|buffer congestion occur|congestion occurs on queue|` +
			`\bmbuf\b.*(fail|insufficient|repeated release|step on memory)`))},
	{ID: "ups_battery", Group: "Device hardware and environment", Name: "UPS on battery or battery fault",
		Hint:     "Mains power lost and running on battery, or battery low",
		Keywords: "(ups|battery) + (on battery|battery power|low|depleted|replace|discharg|bypass|fail)",
		match:    text(rx(`(ups|battery).*(on battery|battery power|low|depleted|replace|discharg|bypass|fail)`))},

	// ---------- Security and configuration ----------
	{ID: "login_fail", Group: "Security and configuration", Name: "Login failure",
		Hint:     "Authentication failure or wrong password",
		Keywords: "login fail / incorrect password / failed login / authentication fail / failed password / invalid user / access denied",
		match:    textNot(rx(`login.?fail|incorrect password|failed (to )?log ?in|failed authentication|failed to authenticate|authorization failed|multiple login failures|authentication fail|auth(entication)? failure|failed password|invalid (user|password)|LOGIN_FAILED|bad password|access denied|password mismatch|maximum authentication attempts exceeded|too many authentication failures|auth failed, \d+ attempts|fail login`), reRelayDenied)},
	{ID: "login_ok", Group: "Security and configuration", Name: "Successful login",
		Hint:     "An operator logged in to the device",
		Keywords: "login success / logged in / accepted password/publickey / LOGIN_SUCCESS / session opened",
		match:    text(rx(`login.?success|logg(ed|ing) in|accepted (password|publickey)|LOGIN_SUCCESS|session opened for user`))},
	{ID: "config_change", Group: "Security and configuration", Name: "Configuration changed or saved",
		Hint:     "Device configuration was modified, committed or saved",
		Keywords: "CONFIG_I / configured from / CFGCHANGE / config changed/saved/commit / SHELL_CMD / UI_COMMIT / write memory",
		match:    text(rx(`CONFIG_I\b|configured from|CFGCHANGE|config(uration)?.*(changed|saved|commit|modif)|SHELL_CMD|UI_COMMIT|write memory`))},
	{ID: "emergency", Group: "Security and configuration", Name: "Emergency or alert severity received",
		Hint:     "Syslog severity <= 1 (Emergency / Alert)",
		Keywords: "Syslog severity <= 1 (0=emerg, 1=alert)",
		match:    func(m *Message) bool { return m.Severity <= 1 }},
	{ID: "crit_or_above", Group: "Security and configuration", Name: "Critical severity or higher received",
		Hint:     "Syslog severity <= 2 (Critical or higher)",
		Keywords: "Syslog severity <= 2 (0=emerg, 1=alert, 2=crit)",
		match:    func(m *Message) bool { return m.Severity <= 2 }},
	{ID: "error_or_above", Group: "Security and configuration", Name: "Error severity or higher received",
		Hint:     "Syslog severity <= 3 (Error or higher)",
		Keywords: "Syslog severity <= 3 (0=emerg, 1=alert, 2=crit, 3=error)",
		match:    func(m *Message) bool { return m.Severity <= 3 }},
}

var catalogByID = func() map[string]*Event {
	m := map[string]*Event{}
	for i := range Catalog {
		m[Catalog[i].ID] = &Catalog[i]
	}
	return m
}()

// EventName returns the event name; unknown events return the ID itself.
func EventName(id string) string {
	if e := catalogByID[id]; e != nil {
		return e.Name
	}
	return id
}

// KnownEvent reports whether an event ID exists.
func KnownEvent(id string) bool { return catalogByID[id] != nil }

// classifyMax is how many leading bytes of the body event recognition looks at. Event keywords (module, mnemonic,
// "changed state to down" and the like) sit at the start; running dozens of regexps over a multi-KB tail costs over
// half a millisecond per long line and recognizes nothing more. Storage, full-text search and rule keywords still use the whole body.
const classifyMax = 1024

// head returns the first n bytes of s without splitting a UTF-8 character.
func head(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// classify tags a log with events.
func (m *Message) classify() {
	m.lowMsg = strings.ToLower(head(m.Message, classifyMax))
	m.low = strings.ToLower(m.Module+" "+m.Mnemonic+" ") + m.lowMsg
	m.Events = m.Events[:0]
	recovered := reRecovery.MatchString(m.low)
	for i := range Catalog {
		if recovered && faultEvent[Catalog[i].ID] {
			continue // "alert recovered" is not a fault
		}
		if Catalog[i].match(m) {
			m.Events = append(m.Events, Catalog[i].ID)
		}
	}
	if m.Light = m.lightReason(recovered); m.Light != "" {
		// A minor log is treated as the lightest level: it does not carry the level-based events, so
		// "error or above" style rules do not fire on a cleared alarm or a configuration failure.
		m.Events = slices.DeleteFunc(m.Events, func(id string) bool { return levelEvent[id] })
	}
	// The lowercase copy is only for recognition. If not cleared, every log carries two extra copies of the body in the write queue (up to 65536 entries) and the recent-log buffer.
	m.low, m.lowMsg = "", ""
}

// HasEvent reports whether a log carries a given event.
func HasEvent(m *Message, id string) bool { return m.HasEvent(id) }

// HasEvent reports whether a log carries a given event.
func (m *Message) HasEvent(id string) bool {
	for _, e := range m.Events {
		if e == id {
			return true
		}
	}
	return false
}

// EventNames returns the event names, for display.
func (m *Message) EventNames() string {
	n := make([]string, len(m.Events))
	for i, e := range m.Events {
		n[i] = EventName(e)
	}
	return strings.Join(n, ", ")
}
