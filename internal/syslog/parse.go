// Package syslog receives and parses Syslog from switches, firewalls and servers.
package syslog

import (
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Severity names; the index is the RFC5424 severity 0-7.
var Severity = []string{"emerg", "alert", "crit", "error", "warning", "notice", "info", "debug"}

// Message is one normalized log entry.
type Message struct {
	Received time.Time         `json:"received"`          // receive time (the time base for live alerting)
	Time     time.Time         `json:"time"`              // device-reported time (may be inaccurate)
	Source   string            `json:"source"`            // sender IP
	Input    string            `json:"input,omitempty"`   // receive method: udp / tcp / tls / file
	Host     string            `json:"host"`              // device hostname
	Severity int               `json:"severity"`          // 0-7, unknown is 6
	Level    string            `json:"level"`             // severity name
	Vendor   string            `json:"vendor"`            // recognized format: cisco / huawei / h3c / zte / juniper / fortinet / hillstone / json / empty
	Module   string            `json:"module"`            // module or program name, e.g. BGP, IFNET, mib2d, sshd
	Mnemonic string            `json:"mnemonic"`          // event name, e.g. ADJCHANGE, SNMP_TRAP_LINK_DOWN
	Message  string            `json:"message"`           // body
	Fields   map[string]string `json:"fields,omitempty"`  // extracted fields: interface, state, key=value, JSON, etc.
	Raw      string            `json:"raw"`               // raw message
	Known    bool              `json:"known"`             // whether a header or vendor format was recognized
	Events   []string          `json:"events,omitempty"`  // event catalog tags, e.g. port_down, http_502
	Light    string            `json:"light,omitempty"`   // shown as the lightest entry, with the reason: "recovery", "config" or "unverified"; computed, not stored
	Matches  []RuleMatch       `json:"matches,omitempty"` // alert rules this line matched, with the push outcome

	low, lowMsg string // lowercase text for event matching (module + mnemonic + body / body only)
}

// InputSNMP marks a log Logbell wrote itself from an alert of the port monitor: the device did not send it.
const InputSNMP = "snmp"

// RuleMatch records one alert rule a log line matched, the keywords that
// matched, and whether the hit was pushed as a notification.
type RuleMatch struct {
	Index      int      `json:"index"`                 // 1-based rule number in the configured list
	Rule       string   `json:"rule"`                  // rule name
	Mode       string   `json:"mode,omitempty"`        // "" normal / "shadow" shadow / "drop" dropped
	Disabled   bool     `json:"disabled,omitempty"`    // preview only: rule is disabled, so a real log would not fire it
	Severity   string   `json:"severity,omitempty"`    // critical / warning / info
	Keywords   []string `json:"keywords,omitempty"`    // fragments of this line that matched (for highlighting)
	PushStatus string   `json:"push_status,omitempty"` // pushed / cooldown / threshold / shadow / muted / acked / no_channel / absent_reset / suppressed; "pending" is transient until the caller resolves the push outcome
	PushDetail string   `json:"push_detail,omitempty"` // why it was or was not pushed
	Fault      string   `json:"-"`                     // a fault this line ends: the log an "expected but absent" rule was waiting for
}

var (
	rePri  = regexp.MustCompile(`^<(\d{1,3})>`)
	re5424 = regexp.MustCompile(`^1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[(?:[^\]\\]|\\.)*\])+) ?(.*)$`)
	// RFC3164 and common variants: the time may carry a year (before or after), milliseconds, a timezone
	re3164 = regexp.MustCompile(`^\*?([A-Z][a-z]{2} +\d{1,2} (?:\d{4} )?\d\d:\d\d:\d\d(?:\.\d+)?(?: \d{4})?)(?: (?:UTC|GMT|CST|CET|CEST|EST|EDT|PST|PDT|JST|KST|BJT|HKT|SGT|IST|MSK)(?:[+-]\d{1,2}(?::?\d\d)?)?)?:? (\S+) (.*)$`)
	// ISO time header as used by rsyslog etc.: 2026-12-04T10:00:00+08:00 host msg
	reISO = regexp.MustCompile(`^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?) (\S+) (.*)$`)
	// program tag: sshd[123]: / kernel: / Ebra:
	reTag = regexp.MustCompile(`^([A-Za-z][\w./-]{0,47})(?:\[(\d+)\])?: (.*)$`)

	// Cisco style (Cisco, Ruijie, Arista, Maipu, etc.): %FAC-SEV-MNEMONIC: or %FAC-SUB-SEV-MNEMONIC:
	reCisco = regexp.MustCompile(`%([A-Z][A-Z0-9_]*)-(?:[A-Z0-9_]+-)?([0-7])-([A-Z0-9_]+)\s*:?\s*(.*)$`)
	// Huawei / H3C: %%01IFNET/4/LINK_STATE(l)[12]:
	reHuawei = regexp.MustCompile(`%%(\d\d)([A-Z0-9_]+)/([0-7])/([A-Za-z0-9_]+)(?:\([a-z]\))?(?:\[\d+\])?:\s*(.*)$`)
	// ZTE ZXR10: ... level 5 occurred ... %IFM% Physical interface ...
	reZTE      = regexp.MustCompile(`%([A-Za-z][A-Za-z0-9_]*)%\s*(.*)$`)
	reZTELevel = regexp.MustCompile(`(?i)\blevel (\d)\b`)
	// Juniper: mib2d[1234]: SNMP_TRAP_LINK_DOWN: ifIndex ...
	reJuniperEvt = regexp.MustCompile(`^([A-Z][A-Z0-9]*_[A-Z0-9_]+):?\s+(.*)$`)
	// Hillstone: Event@SYS: / Configuration@ADMIN:
	reHillstone = regexp.MustCompile(`\b(Event|Security|Configuration|Network|Traffic|Alarm|Threat|Debug)@([A-Z][A-Z0-9_]*):\s*(.*)$`)
	// F5 BIG-IP: err mcpd[5418]: 01071682:3: Virtual server ...
	reF5       = regexp.MustCompile(`^(?:(?:emerg|alert|crit|err|warning|notice|info|debug)\s+)?([A-Za-z][A-Za-z0-9_.-]{1,31})(?:\[\d+\])?:\s+([0-9a-fA-F]{8}):([0-7]):\s*(.*)$`)
	reF5Daemon = regexp.MustCompile(`^(emerg|alert|crit|err|warning|notice|info|debug)\s+(tmm|chmand|mcpd|sod|bigd|gtmd|alertd|icrd|bcm56xxd|sshd|ntpd)\[\d+\]:\s*(.*)$`)
	// MikroTik RouterOS: system,error,critical login failure ...
	reMikroTik = regexp.MustCompile(`^(system|interface|bgp|ospf|route|dhcp|firewall|ipsec|ppp|wireless|caps|certificate|critical|health|l2tp|ovpn|sstp|wireguard|vrrp|script|ups|ssld|ntp),(?:[a-z]+,){0,3}(?:info|warning|error|critical|debug|account|packet)\s+`)
	// Dell iDRAC EEMI codes (TMP0120, PSU0003, PDR1001, MEM0001, BAT0002, etc.)
	reDellEEMI = regexp.MustCompile(`^(?:TMP|PSU|FAN|MEM|CPU|PDR|VDR|BAT|RAC|SEC|STOR|NIC|SYS|VLT|PWR|SWC|AMP|HWC|CTL|ENC|ASR|PCI|BIOS|USR)\d{2,4}$`)
	// Lenovo XCC event codes: FQXS + 3 letters + 4 digits + 1 letter (e.g. FQXSPPW0006I)
	reLenovoXCC = regexp.MustCompile(`\b(FQXS[A-Z]{3}\d{4}[A-Z])\b`)
	reIPMISEL   = regexp.MustCompile(`\|\s*(?:Asserted|Deasserted)\b`)
	reHPEiLO    = regexp.MustCompile(`(?:Uncorrectable (?:Machine Check Exception|UPI Error|Memory Error)|System (?:Power Supply|Fan) \d+|System Overheating:|Physical Drive (?:Failed|Predictive Failure))`)
	paloTypes   = map[string]bool{"SYSTEM": true, "THREAT": true, "TRAFFIC": true, "CONFIG": true, "GLOBALPROTECT": true, "HIPMATCH": true, "USERID": true, "CORRELATION": true}
	// timestamp residue: "123: *Dec  4 10:00:00.123:" at the start of a Cisco body
	reLeadTS = regexp.MustCompile(`^(?:\d+: )?\*?[A-Z][a-z]{2} +\d{1,2} (?:\d{4} )?\d\d:\d\d:\d\d(?:\.\d+)?(?: [A-Z]{3,4})?: `)

	levelWords = map[string]int{"emerg": 0, "emergency": 0, "alert": 1, "crit": 2, "critical": 2, "fatal": 2, "err": 3, "error": 3,
		"warn": 4, "warning": 4, "notice": 5, "notif": 5, "notification": 5, "info": 6, "information": 6, "informational": 6, "debug": 7}
	reLevelWord = regexp.MustCompile(`(?i)\b(emerg(?:ency)?|alert|crit(?:ical)?|fatal|err(?:or)?|warn(?:ing)?|notice)\b`)
)

// Parse parses one log line; no format can fail, worst case it is treated as plain text.
func Parse(line, source string, now time.Time) Message {
	line = strings.TrimRight(line, "\r\n\x00")
	m := Message{Received: now, Time: now, Source: source, Severity: -1, Raw: line}
	rest := line
	if p := rePri.FindStringSubmatch(rest); p != nil {
		if pri, _ := strconv.Atoi(p[1]); pri < 192 { // rePri only matches 1-3 digits
			m.Severity = pri % 8
			m.Known = true
		}
		rest = rest[len(p[0]):]
	}
	rest = m.header(rest, now)
	if net.ParseIP(m.Source) == nil {
		if ip := net.ParseIP(m.Host); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
			m.Source = m.Host // device identity trusts a valid IP first
		}
	}
	rest = reLeadTS.ReplaceAllString(rest, "")
	rest = m.vendor(rest)
	if m.Vendor == "" {
		if r, ok := m.parseAccess(rest); ok {
			rest, m.Known = r, true
		}
	}
	m.Message = strings.TrimSpace(rest)
	m.extractFields()
	if m.Vendor == "fortinet" {
		if id := m.Fields["logid"]; id != "" && m.Mnemonic == "" {
			m.Mnemonic = id
		}
		if sub := m.Fields["subtype"]; sub != "" {
			m.Module = sub
		} else if typ := m.Fields["type"]; typ != "" && m.Module == "" {
			m.Module = typ
		}
	}
	// the severity field carried by structured logs (Fortinet, JSON) is more accurate than the header PRI
	if m.Vendor == "fortinet" || m.Vendor == "json" || m.Vendor == "caddy" {
		for _, k := range []string{"level", "severity"} {
			if lv, ok := levelWords[strings.ToLower(m.Fields[k])]; ok {
				m.Severity = lv
				break
			}
		}
	}
	// access logs: the sender PRI is usually a fixed value, the HTTP status code decides
	if st := m.Fields["status"]; st != "" && (m.Vendor == "access" || m.Vendor == "traefik" || m.Vendor == "haproxy") {
		m.Severity = statusSeverity(st)
	}
	if m.Severity < 0 { // with neither PRI nor a vendor severity, infer from keywords
		m.Severity = 6
		if w := reLevelWord.FindString(m.Message); w != "" {
			m.Severity = levelWords[strings.ToLower(w)]
		}
		if lv, ok := levelWords[strings.ToLower(m.Fields["level"])]; ok {
			m.Severity = lv
		}
	}
	m.Level = Severity[m.Severity]
	m.classify()
	return m
}

// Reclassify re-tags events after extra fields (e.g. port_desc) are added.
func (m *Message) Reclassify() { m.classify() }

// header splits out time, hostname and program tag, returning the remaining body.
func (m *Message) header(rest string, now time.Time) string {
	if s := re5424.FindStringSubmatch(rest); s != nil {
		if t, err := time.Parse(time.RFC3339Nano, s[1]); err == nil {
			m.Time = t
		}
		m.Host, m.Module, m.Known = dash(s[2]), dash(s[3]), true
		if msgid := dash(s[5]); msgid != "" {
			m.Mnemonic = msgid
		}
		if sd := s[6]; sd != "-" {
			m.addField("sd", sd)
		}
		return s[7]
	}
	if s := re3164.FindStringSubmatch(rest); s != nil {
		m.Time, m.Host, m.Known = parse3164Time(s[1], now), s[2], true
		rest = s[3]
	} else if s := reISO.FindStringSubmatch(rest); s != nil {
		if t, err := time.Parse(time.RFC3339Nano, strings.Replace(fixTZ(s[1]), " ", "T", 1)); err == nil {
			m.Time = t
		}
		m.Host, m.Known = s[2], true
		rest = s[3]
	}
	if t := reTag.FindStringSubmatch(rest); t != nil {
		if m.Module == "" {
			m.Module = t[1]
		}
		rest = t[3]
	}
	return rest
}

// submatchIf runs an unanchored regex only when a guard character is present, avoiding a full-text scan of every log.
func submatchIf(ok bool, re *regexp.Regexp, s string) []string {
	if !ok {
		return nil
	}
	return re.FindStringSubmatch(s)
}

// vendor recognizes vendor formats, fills Vendor/Module/Mnemonic/Severity, and returns the body.
func (m *Message) vendor(rest string) string {
	if v := submatchIf(strings.Contains(rest, "%"), reHuawei, rest); v != nil {
		m.Vendor = "huawei"
		if v[1] == "10" {
			m.Vendor = "h3c"
		}
		m.Module, m.Mnemonic, m.Known = v[2], v[4], true
		m.Severity, _ = strconv.Atoi(v[3]) // the regexp only matches a single digit here
		return v[5]
	}
	if v := submatchIf(strings.Contains(rest, "%"), reCisco, rest); v != nil {
		m.Vendor, m.Module, m.Mnemonic, m.Known = "cisco", v[1], v[3], true
		m.Severity, _ = strconv.Atoi(v[2]) // the regexp only matches a single digit here
		return v[4]
	}
	if v := submatchIf(strings.Contains(rest, "@"), reHillstone, rest); v != nil {
		m.Vendor, m.Module, m.Mnemonic, m.Known = "hillstone", v[1], v[2], true
		return v[3]
	}
	if v := submatchIf(strings.Contains(rest, "%"), reZTE, rest); v != nil {
		m.Vendor, m.Module, m.Known = "zte", v[1], true
		if l := reZTELevel.FindStringSubmatch(rest); l != nil {
			if n, _ := strconv.Atoi(l[1]); n <= 7 { // reZTELevel only matches digits
				m.Severity = n
			}
		}
		return v[2]
	}
	if strings.HasPrefix(strings.TrimSpace(rest), "{") {
		return rest // JSON is handled in extractFields
	}
	if strings.Contains(rest, "logid=") && (strings.Contains(rest, "devname=") || strings.Contains(rest, "type=")) {
		m.Vendor, m.Known = "fortinet", true
		return rest
	}
	if strings.HasPrefix(rest, "1,") {
		if parts := strings.SplitN(rest, ",", 11); len(parts) >= 9 && paloTypes[parts[3]] {
			m.Vendor, m.Known = "paloalto", true
			if parts[4] != "" {
				m.Module = strings.ToLower(parts[4])
				m.addField("subtype", parts[4])
			} else {
				m.Module = strings.ToLower(parts[3])
			}
			if parts[3] == "SYSTEM" && parts[8] != "" {
				m.Mnemonic = parts[8]
			}
			return rest
		}
	}
	if v := submatchIf(strings.Contains(rest, ":"), reF5, rest); v != nil {
		m.Vendor, m.Module, m.Mnemonic, m.Known = "f5", v[1], strings.ToLower(v[2]), true
		if sev, err := strconv.Atoi(v[3]); err == nil {
			m.Severity = sev
		}
		return v[4]
	}
	if v := submatchIf(strings.Contains(rest, "]:"), reF5Daemon, rest); v != nil {
		m.Vendor, m.Module, m.Known = "f5", v[2], true
		if lv, ok := levelWords[v[1]]; ok {
			m.Severity = lv
		}
		return v[3]
	}
	if v := submatchIf(strings.Contains(rest, ","), reMikroTik, rest); v != nil {
		m.Vendor, m.Module, m.Known = "mikrotik", v[1], true
		return rest
	}
	if m.Module != "" {
		if v := reJuniperEvt.FindStringSubmatch(rest); v != nil {
			m.Vendor, m.Mnemonic, m.Known = "juniper", v[1], true
			return v[2]
		}
		modLow := strings.ToLower(m.Module)
		switch {
		case strings.HasPrefix(modLow, "hpe-") || strings.HasPrefix(modLow, "vsx-") ||
			modLow == "intfd" || modLow == "arpmgrd" || modLow == "dhcp-snooping" || modLow == "vsfd" || modLow == "sapd" ||
			modLow == "lacpd" || modLow == "loop-protectd" || modLow == "mstpd" || modLow == "vrrpd" ||
			(modLow == "lldpd" && strings.Contains(rest, "1/1/")) ||
			(m.Module == "FFI" && strings.Contains(rest, "port ")) ||
			(modLow == "ports" && strings.Contains(rest, " is now ")) ||
			(modLow == "stm" && strings.Contains(rest, "Aruba AP")) ||
			(modLow == "wms" && (strings.Contains(rest, "Rogue AP") || strings.Contains(rest, "<124001>"))) ||
			(modLow == "authmgr" && strings.Contains(rest, "ClearPass")):
			m.Vendor, m.Known = "hp", true
			return rest
		case reDellEEMI.MatchString(m.Module):
			m.Vendor, m.Mnemonic, m.Known = "bmc", m.Module, true
			m.Module = "idrac"
			return rest
		case modLow == "ipmievd" || modLow == "ipmi" || modLow == "ibmc" || strings.HasPrefix(modLow, "ilo"):
			m.Vendor, m.Known = "bmc", true
			return rest
		}
	}
	if v := submatchIf(strings.Contains(rest, "FQXS"), reLenovoXCC, rest); v != nil {
		m.Vendor, m.Module, m.Mnemonic, m.Known = "bmc", "xcc", v[1], true
		return rest
	}
	if strings.Contains(rest, "iLO ") || strings.Contains(rest, "iBMC") || strings.Contains(rest, "IPMI SEL") ||
		submatchIf(strings.Contains(rest, "|"), reIPMISEL, rest) != nil ||
		reHPEiLO.MatchString(rest) {
		m.Vendor, m.Known = "bmc", true
		return rest
	}
	return rest
}

func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

func fixTZ(s string) string { // +0800 -> +08:00
	if n := len(s); n > 5 && (s[n-5] == '+' || s[n-5] == '-') && s[n-3] != ':' {
		return s[:n-2] + ":" + s[n-2:]
	}
	return s
}

func parse3164Time(s string, now time.Time) time.Time {
	s = strings.Join(strings.Fields(s), " ")
	if i := strings.IndexByte(s, '.'); i > 0 { // strip milliseconds
		j := i + 1
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		s = s[:i] + s[j:]
	}
	for _, layout := range []string{"Jan 2 2006 15:04:05", "Jan 2 15:04:05 2006", "Jan 2 15:04:05"} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			if t.Year() == 0 {
				t = t.AddDate(now.Year(), 0, 0)
				if t.After(now.Add(24 * time.Hour)) { // year rollover
					t = t.AddDate(-1, 0, 0)
				}
			}
			return t
		}
	}
	return now
}
