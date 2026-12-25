package syslog

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	// port names: common spellings from Cisco, Huawei, H3C, Ruijie, ZTE, Juniper, Arista, etc.
	reIface = regexp.MustCompile(`(?i)\b(` +
		`(?:Hundred|Forty|Twenty[- ]?Five|Ten|Two)?[- ]?Gig(?:abit)?[- ]?E(?:thernet)?|HundredGigE|FortyGigE|TwentyFiveGigE|TenGigE|` +
		`XGigabitEthernet|FastEthernet|Ethernet|Eth-Trunk|Port-channel|Bridge-Aggregation|Route-Aggregation|Vlan-?interface|Vlanif|` +
		`AggregatePort|Tunnel|Loopback|Serial|MEth|` +
		`100GE|40GE|25GE|10GE|XGE|GE|Te|Gi|Fa|Fo|Hu|Twe|Eth|Et|Po|` +
		`x?gei|ge|xe|et|ae|irb|ethernet|port` +
		`)[-_ ]?(\d+(?:[/:.]\d+)*)\b`)
)

// mayNameIface says quickly that reIface cannot match, which holds for most lines: a port name is one of a few words directly before a number,
// with at most one separator between them. The words are told by their last two letters.
func mayNameIface(s string) bool {
	for i := 2; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			continue
		}
		j := i - 1
		if c := s[j]; c == '-' || c == '_' || c == ' ' {
			j--
		}
		if j < 1 {
			continue
		}
		a, b := s[j-1], s[j]
		if a >= utf8.RuneSelf || b >= utf8.RuneSelf { // (?i)k also matches the Kelvin sign
			return true
		}
		switch string([]byte{a | 0x20, b | 0x20}) {
		case "ge", "te", "-e", " e", "et", "nk", "el", "ce", "if", "rt", "ck", "al", "th", "gi", "fa", "fo", "hu", "we", "po", "ei", "xe", "ae", "rb":
			return true
		case "on": // Bridge-Aggregation, but not every connection and session
			if j >= 4 && strings.EqualFold(s[j-4:j+1], "ation") {
				return true
			}
		}
	}
	return false
}

func (m *Message) addField(k, v string) {
	if m.Fields == nil {
		m.Fields = map[string]string{}
	}
	if _, ok := m.Fields[k]; !ok {
		m.Fields[k] = v
	}
}

// extractFields extracts fields from the body: JSON, key=value, Chinese key:value, port name, up/down state.
func (m *Message) extractFields() {
	msg := m.Message
	switch {
	case strings.HasPrefix(msg, "{") && json.Valid([]byte(msg)):
		var obj map[string]any
		if json.Unmarshal([]byte(msg), &obj) == nil {
			flatten("", obj, m)
			m.Known = true
			if m.Vendor == "" {
				m.Vendor = "json"
			}
			for _, k := range []string{"message", "msg", "short_message", "log"} {
				if v, ok := m.Fields[k]; ok && v != "" {
					m.Message = v
					break
				}
			}
			for _, k := range []string{"host", "hostname", "devname", "device"} {
				if v := m.Fields[k]; v != "" && m.Host == "" {
					m.Host = v
				}
			}
			m.normalizeJSONAccess()
		}
	case m.Vendor == "access" || m.Vendor == "traefik" || m.Vendor == "haproxy":
		// access logs are already parsed positionally; no further key=value extraction (so URL parameters are not taken as fields)
	default:
		var kvs [][]string
		if strings.Contains(msg, "=") {
			kvs = findKV(msg)
		}
		if len(kvs) >= 2 || (len(kvs) == 1 && strings.HasPrefix(msg, kvs[0][1]+"=")) {
			for _, kv := range kvs {
				v := kv[2]
				if len(v) >= 2 && v[0] == '"' {
					v = strings.ReplaceAll(v[1:len(v)-1], `\"`, `"`)
				}
				m.addField(kv[1], v)
			}
		}
	}
	if m.Vendor == "fortinet" {
		if v := m.Fields["devname"]; v != "" {
			m.Host = v
		}
		if v := m.Fields["msg"]; v != "" {
			m.Message = v
		}
		m.Module, m.Mnemonic = m.Fields["subtype"], m.Fields["logid"]
	}
	// port name: prefer ifName / interface from key=value
	for _, k := range []string{"ifName", "interface", "intf", "port"} {
		if v := m.Fields[k]; v != "" {
			m.addField("interface", v)
			break
		}
	}
	if mayNameIface(m.Message) {
		if f := reIface.FindStringSubmatch(m.Message); f != nil && !isTCPPort(m.Message, f) {
			m.addField("interface", strings.ReplaceAll(f[0], " ", ""))
		}
	}
	m.extractAuth()
	// state: the last up / down to appear ("changed state to down", "is down")
	st := lastState(m.Message)
	if st == "" && strings.Contains(m.Message, "-line") {
		st = nowLineState(m.Message) // HP / Aruba ProCurve: port 20 is now on-line / off-line
	}
	if st != "" {
		m.addField("state", st)
	}
}

var reNowLine = regexp.MustCompile(`(?i)\bis now (on|off)-line\b`)

// nowLineState recognizes HP / Aruba ProCurve "is now on-line / off-line".
func nowLineState(s string) string {
	f := reNowLine.FindStringSubmatch(s)
	switch {
	case f == nil:
		return ""
	case strings.EqualFold(f[1], "on"):
		return "up"
	}
	return "down"
}

func flatten(prefix string, v any, m *Message) {
	switch x := v.(type) {
	case map[string]any:
		for k, vv := range x {
			if prefix != "" {
				k = prefix + "." + k
			}
			flatten(k, vv, m)
		}
	case []any:
		b, _ := json.Marshal(x) // x came from json.Unmarshal, so it always marshals back
		m.addField(prefix, string(b))
	case nil:
		m.addField(prefix, "")
	case float64:
		m.addField(prefix, strconv.FormatFloat(x, 'f', -1, 64))
	default:
		m.addField(prefix, fmt.Sprint(x))
	}
}

var (
	reIP = `((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})`
	// source address: from 1.2.3.4 / [Source: 1.2.3.4] / UserAddress=1.2.3.4 / (IP: 1.2.3.4) / from host '1.2.3.4' / srcip=1.2.3.4
	reAuthIP = regexp.MustCompile(`(?i)(?:\bfrom(?: host)?|source|src_?ip|srcip|user_?address|ip_?addr(?:ess)?|ipaddr|\bip|\baddress|\bhost|rhost|client(?:_?ip)?|remote_?addr(?:ess)?)\s*[:=]?\s*['"\[(]?` + reIP + `\b`)
	// username: for user 'admin' / [user: admin] / UserName=admin / user admin / for invalid user test / for root from
	reAuthUser = regexp.MustCompile(`(?i)(?:for (?:invalid |illegal )?user|\buser(?:_?name)?|\busr|account|login)\s*[:=]?\s*['"\[]?([A-Za-z0-9_.@\\-]{1,64})|password for (?:invalid user )?([A-Za-z0-9_.@-]{1,64}) from`)
)

var reFTPUser = regexp.MustCompile(`\] \[([^\]\s]+)\] (?:OK|FAIL) LOGIN`)

// extractAuth extracts username and source IP (src_ip / user) from login-related logs.
func (m *Message) extractAuth() {
	s := m.Message
	low := strings.ToLower(s)
	if !strings.Contains(low, "login") && !strings.Contains(low, "auth") && !strings.Contains(low, "password") &&
		!strings.Contains(low, "logged") && !strings.Contains(low, "session opened") {
		return
	}
	for _, k := range []string{"srcip", "src_ip", "remip", "rip", "client_ip", "UserAddress", "IPAddress", "Ip", "ip"} {
		if v := m.Fields[k]; v != "" {
			m.addField("src_ip", v)
			break
		}
	}
	for _, k := range []string{"user", "UserName", "User", "username"} {
		if v := m.Fields[k]; v != "" {
			m.Fields["user"] = strings.Trim(v, "<>") // dovecot writes user=<bob>
			break
		}
	}
	if v := reAuthIP.FindStringSubmatch(s); v != nil && strings.ContainsAny(v[1], ".:") && v[1] != ":" {
		m.addField("src_ip", strings.Trim(v[1], "[]()'\""))
	}
	if v := reFTPUser.FindStringSubmatch(s); v != nil && m.Fields["user"] == "" { // vsftpd: [pid 1] [bob] FAIL LOGIN: Client "ip"
		m.addField("user", v[1])
		return
	}
	for _, v := range reAuthUser.FindAllStringSubmatch(s, -1) {
		u := v[1]
		if u == "" {
			u = v[2]
		}
		switch strings.ToLower(u) {
		case "", "failed", "fail", "success", "succeeded", "from", "for", "is", "the", "authentication", "on", "via", "to", "login", "user", "name", "client":
			continue
		}
		m.addField("user", strings.Trim(u, "'\"[]"))
		break
	}
}

// lastState returns the last standalone up/down in the body (case-insensitive), or "" if none.
// Hand scan instead of regex FindAll: it runs on every log, and regex backtracking was a top parse cost.
func lastState(s string) string {
	last := ""
	for i := 0; i < len(s); i++ {
		var w string
		switch {
		case i+2 <= len(s) && strings.EqualFold(s[i:i+2], "up"):
			w = "up"
		case i+4 <= len(s) && strings.EqualFold(s[i:i+4], "down"):
			w = "down"
		default:
			continue
		}
		before := i == 0 || !isWordByte(s[i-1])
		after := i+len(w) == len(s) || !isWordByte(s[i+len(w)])
		if before && after {
			last = w
			i += len(w) - 1
		}
	}
	return last
}

func isWordByte(c byte) bool {
	return c == '_' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c >= 0x80
}

var reTCPPortCtx = regexp.MustCompile(`(?i)(\d|src|dst|source|destination|local|remote|tcp|udp|sport|dport) ?port[- _]?\d+`)

// isTCPPort reports whether "port 22" is a transport-layer port (e.g. from 1.2.3.4 port 22 in an ssh login log), not a switch port.
func isTCPPort(msg string, f []string) bool {
	return strings.EqualFold(f[1], "port") && reTCPPortCtx.MatchString(msg)
}
