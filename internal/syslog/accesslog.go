package syslog

import (
	"regexp"
	"strconv"
	"strings"
)

// Web server and reverse-proxy logs: Nginx, Apache, HAProxy, Caddy, Traefik.
// Unified extracted fields: client_ip method path status bytes referer ua duration_ms upstream backend server termination.
// Purpose: once such logs arrive via Syslog forwarding, the fields can be used directly in rule field conditions (e.g. a ratio rule on status >= 500);
// severity follows the HTTP status code; there is no dedicated HTTP event, field conditions express it.
var (
	// Combined / Common Log Format (Nginx, Apache and Traefik CLF all start this way), possibly followed by custom fields
	reCLF = regexp.MustCompile(`^(\S+) \S+ (\S+) \[([^\]]+)\] "(?:([A-Z]{3,10}) (\S+)(?: HTTP/[\d.]+)?|[^"]*)" (\d{3}|-) (\d+|-)(?: "([^"]*)" "([^"]*)")?(.*)$`)
	// Traefik CLF tail: <request count> "<route>" "<backend URL>" <duration>ms
	reTraefikTail = regexp.MustCompile(`^ (\d+) "([^"]*)" "([^"]*)" (\d+)ms`)
	// Common Nginx custom tail: rt=0.123 uct="0.001" urt="0.120" / request_time / upstream_status
	reNginxRT = regexp.MustCompile(`\b(?:rt|request_time)=([\d.]+)`)
	reNginxUS = regexp.MustCompile(`\b(?:us|upstream_status)="?(\d{3})`)

	// Nginx error log: 2026/12/04 10:00:00 [error] 123#0: *45 connect() failed (111: Connection refused) while connecting to upstream, client: 1.2.3.4, ...
	reNginxErr = regexp.MustCompile(`^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(\w+)\] \d+#\d+: (?:\*\d+ )?(.*)$`)
	reNginxKV  = regexp.MustCompile(`, (client|server|request|upstream|host): "?([^",]*)"?`)
	// Apache 2.4 error log: [Thu Dec 04 10:00:00.123 2026] [proxy:error] [pid 123] (111)Connection refused: AH00957: ...
	reApacheErr = regexp.MustCompile(`^\[[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d [\d:.]+ \d{4}\] \[(?:(\w+):)?(\w+)\] (?:\[pid \d+(?::tid \d+)?\] )?(?:\(\d+\))?(.*)$`)
	reApacheCli = regexp.MustCompile(`\[client ([\d.:a-fA-F]+?)(?::\d+)?\]`)

	// HAProxy HTTP / TCP log: 1.2.3.4:5678 [04/Dec/2026:10:00:00.123] fe be/srv 0/0/1/2/3 502 123 - - SH-- 1/1/0/0/0 0/0 "GET / HTTP/1.1"
	reHAProxyHTTP = regexp.MustCompile(`^([\d.:a-fA-F]+):\d+ \[[^\]]+\] (\S+) ([^/ ]+)/(\S+) (-?\d+)/(-?\d+)/(-?\d+)/(-?\d+)/\+?(-?\d+) (-?\d{1,3}) \+?(\d+) \S+ \S+ (\S{4}) [\d/+]+ [\d/]+ (?:\{[^}]*\} )*"(?:([A-Z]+) (\S+)[^"]*)?"?`)
	reHAProxyTCP  = regexp.MustCompile(`^([\d.:a-fA-F]+):\d+ \[[^\]]+\] (\S+) ([^/ ]+)/(\S+) (-?\d+)/(-?\d+)/\+?(-?\d+) \+?(\d+) (\S{2}) `)
	// HAProxy state message: Server be/srv1 is DOWN, reason: Layer4 connection problem ...
	reHAProxyState = regexp.MustCompile(`^(?:\[[A-Z]+\] \(\d+\) : )?(Server|Backend|Proxy) ([^/ ]+)(?:/(\S+))? (?:is|has) (DOWN|UP|no server available|stopped|started)`)
)

// parseAccess recognizes Web / proxy logs. Called after the vendor formats; on success it sets Vendor and the fields.
func (m *Message) parseAccess(rest string) (string, bool) {
	s := strings.TrimSpace(rest)
	if v := reHAProxyHTTP.FindStringSubmatch(s); v != nil {
		m.Vendor = "haproxy"
		m.addField("client_ip", v[1])
		m.addField("frontend", v[2])
		m.addField("backend", v[3])
		if v[4] != "<NOSRV>" {
			m.addField("server", v[4])
		}
		m.addField("duration_ms", v[9])
		m.addField("status", v[10])
		m.addField("bytes", v[11])
		m.addField("termination", v[12])
		m.addField("method", v[13])
		m.addField("path", v[14])
		return s, true
	}
	if v := reHAProxyTCP.FindStringSubmatch(s); v != nil {
		m.Vendor = "haproxy"
		m.addField("client_ip", v[1])
		m.addField("frontend", v[2])
		m.addField("backend", v[3])
		if v[4] != "<NOSRV>" {
			m.addField("server", v[4])
		}
		m.addField("duration_ms", v[7])
		m.addField("bytes", v[8])
		m.addField("termination", v[9])
		return s, true
	}
	if v := reHAProxyState.FindStringSubmatch(s); v != nil {
		m.Vendor = "haproxy"
		m.addField("backend", v[2])
		if v[3] != "" {
			m.addField("server", v[3])
		}
		st := strings.ToLower(v[4])
		if st == "down" || st == "no server available" || st == "stopped" {
			m.addField("state", "down")
			if m.Severity < 0 || m.Severity > 3 {
				m.Severity = 3
			}
		} else {
			m.addField("state", "up")
		}
		return s, true
	}
	if v := reCLF.FindStringSubmatch(s); v != nil {
		m.Vendor = "access"
		m.addField("client_ip", v[1])
		if v[2] != "-" {
			m.addField("user", v[2])
		}
		m.addField("method", v[4])
		m.addField("path", v[5])
		if v[6] != "-" {
			m.addField("status", v[6])
		}
		if v[7] != "-" {
			m.addField("bytes", v[7])
		}
		if v[8] != "" && v[8] != "-" {
			m.addField("referer", v[8])
		}
		if v[9] != "" && v[9] != "-" {
			m.addField("ua", v[9])
		}
		tail := v[10]
		if t := reTraefikTail.FindStringSubmatch(tail); t != nil {
			m.Vendor = "traefik"
			m.addField("router", t[2])
			m.addField("upstream", t[3])
			m.addField("duration_ms", t[4])
		}
		if t := reNginxRT.FindStringSubmatch(tail); t != nil {
			if f, err := strconv.ParseFloat(t[1], 64); err == nil {
				m.addField("duration_ms", strconv.Itoa(int(f*1000)))
			}
		}
		if t := reNginxUS.FindStringSubmatch(tail); t != nil {
			m.addField("upstream_status", t[1])
		}
		if m.Severity < 0 {
			m.Severity = statusSeverity(v[6])
		}
		return s, true
	}
	if v := reNginxErr.FindStringSubmatch(s); v != nil {
		m.Vendor = "nginx"
		m.addField("level", v[2])
		msg := v[3]
		for _, kv := range reNginxKV.FindAllStringSubmatch(msg, -1) {
			k := kv[1]
			if k == "client" {
				k = "client_ip"
			}
			m.addField(k, kv[2])
		}
		if i := strings.Index(msg, ", client: "); i > 0 {
			msg = msg[:i]
		}
		if lv, ok := levelWords[strings.ToLower(v[2])]; ok && m.Severity < 0 {
			m.Severity = lv
		}
		return msg, true
	}
	if v := reApacheErr.FindStringSubmatch(s); v != nil {
		m.Vendor = "apache"
		if v[1] != "" {
			m.Module = v[1]
		}
		m.addField("level", v[2])
		if c := reApacheCli.FindStringSubmatch(s); c != nil {
			m.addField("client_ip", c[1])
		}
		if lv, ok := levelWords[strings.ToLower(v[2])]; ok && m.Severity < 0 {
			m.Severity = lv
		}
		return strings.TrimSpace(v[3]), true
	}
	return rest, false
}

// normalizeJSONAccess maps Caddy / Traefik JSON access-log fields to the unified field names.
func (m *Message) normalizeJSONAccess() {
	f := m.Fields
	alias := func(to string, from ...string) {
		for _, k := range from {
			if v := f[k]; v != "" {
				m.addField(to, v)
				return
			}
		}
	}
	switch {
	case f["logger"] != "" && strings.HasPrefix(f["logger"], "http."): // Caddy
		m.Vendor = "caddy"
		alias("client_ip", "request.client_ip", "request.remote_ip")
		alias("method", "request.method")
		alias("path", "request.uri")
		alias("host_header", "request.host")
		if d := f["duration"]; d != "" { // seconds
			if x, err := strconv.ParseFloat(d, 64); err == nil {
				m.addField("duration_ms", strconv.Itoa(int(x*1000)))
			}
		}
		alias("bytes", "size")
		if e := f["error"]; e != "" && m.Message == "" {
			m.Message = e
		}
	case f["RequestMethod"] != "" || f["DownstreamStatus"] != "": // Traefik
		m.Vendor = "traefik"
		alias("client_ip", "ClientHost", "ClientAddr")
		alias("method", "RequestMethod")
		alias("path", "RequestPath")
		alias("status", "DownstreamStatus")
		alias("upstream_status", "OriginStatus")
		alias("router", "RouterName")
		alias("backend", "ServiceName")
		alias("upstream", "ServiceURL")
		alias("bytes", "DownstreamContentSize")
		if d := f["Duration"]; d != "" { // nanoseconds
			if x, err := strconv.ParseFloat(d, 64); err == nil {
				m.addField("duration_ms", strconv.Itoa(int(x/1e6)))
			}
		}
		if m.Message == "" || m.Message == msgOf(f) || strings.HasPrefix(m.Message, "{") { // Without a msg field, Message is still the whole JSON line
			m.Message = strings.TrimSpace(f["RequestMethod"] + " " + f["RequestPath"] + " " + f["DownstreamStatus"])
		}
	}
	if st := f["status"]; st != "" && f["level"] == "" {
		m.Severity = statusSeverity(st)
	}
}

func msgOf(f map[string]string) string { return f["msg"] }

// statusSeverity: 5xx is error, 4xx is warning, everything else is info.
func statusSeverity(status string) int {
	switch {
	case strings.HasPrefix(status, "5"):
		return 3
	case strings.HasPrefix(status, "4"):
		return 4
	}
	return 6
}
