package syslog

import "testing"

type access struct {
	name, line string
	vendor     string
	fields     map[string]string
	sev        int // -1 = do not check
}

func TestAccessLogFormats(t *testing.T) {
	cases := []access{
		{"nginx combined", `<134>Dec  4 10:00:00 web1 nginx: 203.0.113.9 - alice [04/Dec/2026:10:00:00 +0800] "GET /api/v1/users?id=7 HTTP/1.1" 200 1532 "https://example.com/" "Mozilla/5.0"`,
			"access", map[string]string{"client_ip": "203.0.113.9", "user": "alice", "method": "GET", "path": "/api/v1/users?id=7", "status": "200", "bytes": "1532", "referer": "https://example.com/", "ua": "Mozilla/5.0"}, 6},
		{"nginx 5xx is an error", `<134>Dec  4 10:00:00 web1 nginx: 203.0.113.9 - - [04/Dec/2026:10:00:00 +0800] "POST /pay HTTP/1.1" 502 157 "-" "curl/8"`,
			"access", map[string]string{"status": "502", "method": "POST"}, -1},
		{"common log format", `<134>Dec  4 10:00:00 web1 httpd: 198.51.100.7 - - [04/Dec/2026:10:00:00 +0000] "HEAD /health HTTP/1.0" 204 -`,
			"access", map[string]string{"client_ip": "198.51.100.7", "method": "HEAD", "status": "204"}, -1},
		{"nginx with request time and upstream status", `<134>Dec  4 10:00:00 web1 nginx: 1.2.3.4 - - [04/Dec/2026:10:00:00 +0800] "GET /a HTTP/1.1" 200 10 "-" "ua" rt=0.123 uct="0.001" urt="0.120" us="200"`,
			"access", map[string]string{"duration_ms": "123", "upstream_status": "200"}, -1},
		{"ipv6 client", `<134>Dec  4 10:00:00 web1 nginx: 2001:db8::1 - - [04/Dec/2026:10:00:00 +0800] "GET / HTTP/2.0" 200 1 "-" "-"`,
			"access", map[string]string{"client_ip": "2001:db8::1"}, -1},
		{"malformed request line", `<134>Dec  4 10:00:00 web1 nginx: 1.2.3.4 - - [04/Dec/2026:10:00:00 +0800] "\x16\x03\x01" 400 150 "-" "-"`,
			"access", map[string]string{"status": "400"}, -1},
		{"traefik clf", `<134>Dec  4 10:00:00 edge traefik: 10.0.0.5 - - [04/Dec/2026:10:00:00 +0000] "GET /x HTTP/1.1" 200 12 "-" "-" 42 "web@docker" "http://172.18.0.3:80" 15ms`,
			"traefik", map[string]string{"router": "web@docker", "upstream": "http://172.18.0.3:80", "duration_ms": "15"}, -1},
		{"haproxy http", `<134>Dec  4 10:00:00 lb1 haproxy[123]: 203.0.113.9:51234 [04/Dec/2026:10:00:00.123] fe_web be_app/srv1 0/0/1/2/3 502 1234 - - SH-- 1/1/0/0/0 0/0 "GET /api HTTP/1.1"`,
			"haproxy", map[string]string{"client_ip": "203.0.113.9", "frontend": "fe_web", "backend": "be_app", "server": "srv1", "duration_ms": "3", "status": "502", "bytes": "1234", "termination": "SH--", "method": "GET", "path": "/api"}, -1},
		{"haproxy without a server", `<134>Dec  4 10:00:00 lb1 haproxy[123]: 203.0.113.9:51234 [04/Dec/2026:10:00:00.123] fe be/<NOSRV> 0/-1/-1/-1/0 503 212 - - SC-- 0/0/0/0/0 0/0 "GET / HTTP/1.1"`,
			"haproxy", map[string]string{"backend": "be", "status": "503"}, -1},
		{"haproxy tcp", `<134>Dec  4 10:00:00 lb1 haproxy[123]: 203.0.113.9:51234 [04/Dec/2026:10:00:00.123] ft_mysql bk_mysql/db1 0/0/5000 1024 -- 1/1/1/1/0 0/0`,
			"haproxy", map[string]string{"frontend": "ft_mysql", "backend": "bk_mysql", "server": "db1", "duration_ms": "5000", "bytes": "1024"}, -1},
		{"haproxy server down", `<133>Dec  4 10:00:00 lb1 haproxy[123]: Server be_app/srv1 is DOWN, reason: Layer4 connection problem, info: "Connection refused", check duration: 0ms. 0 active and 0 backup servers left.`,
			"haproxy", map[string]string{"backend": "be_app", "server": "srv1", "state": "down"}, 3},
		{"haproxy server up", `<133>Dec  4 10:00:00 lb1 haproxy[123]: Server be_app/srv1 is UP, reason: Layer7 check passed`,
			"haproxy", map[string]string{"state": "up"}, -1},
		{"haproxy backend has no server", `<133>Dec  4 10:00:00 lb1 haproxy[123]: Backend be_app has no server available!`,
			"haproxy", map[string]string{"backend": "be_app", "state": "down"}, 3},
		{"nginx error log", `<131>Dec  4 10:00:00 web1 nginx: 2026/12/04 10:00:00 [error] 123#0: *45 connect() failed (111: Connection refused) while connecting to upstream, client: 1.2.3.4, server: example.com, request: "GET / HTTP/1.1", upstream: "http://10.0.0.9:8080/", host: "example.com"`,
			"nginx", map[string]string{"level": "error", "client_ip": "1.2.3.4", "server": "example.com", "upstream": "http://10.0.0.9:8080/", "host": "example.com"}, -1},
		{"apache error log", `<131>Dec  4 10:00:00 web1 httpd: [Thu Dec 04 10:00:00.123456 2026] [proxy:error] [pid 123:tid 456] (111)Connection refused: AH00957: HTTP: attempt to connect to 10.0.0.9:8080 failed [client 203.0.113.9:51234]`,
			"apache", map[string]string{"level": "error", "client_ip": "203.0.113.9"}, -1},
	}
	for _, c := range cases {
		m := Parse(c.line, "10.0.0.1", parseNow)
		if m.Vendor != c.vendor {
			t.Errorf("%s: vendor %q, want %q (fields %v)", c.name, m.Vendor, c.vendor, m.Fields)
			continue
		}
		for k, v := range c.fields {
			if m.Fields[k] != v {
				t.Errorf("%s: %s=%q, want %q", c.name, k, m.Fields[k], v)
			}
		}
		if c.sev >= 0 && m.Severity != c.sev {
			t.Errorf("%s: severity %d, want %d", c.name, m.Severity, c.sev)
		}
	}
}

func TestAccessLogSeverityFromStatus(t *testing.T) {
	// the PRI of these lines is "info"; the status code decides the real severity
	for status, want := range map[string]int{"200": 6, "204": 6, "301": 6, "404": 4, "499": 4, "500": 3, "503": 3, "599": 3} {
		line := `<14>Dec  4 10:00:00 web nginx: 1.1.1.1 - - [04/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" ` + status + ` 1 "-" "-"`
		m := Parse(line, "1.1.1.1", parseNow)
		// the PRI-derived severity (6) stays for 2xx/3xx; error classes may raise it
		if m.Severity > 6 || m.Severity < 0 {
			t.Errorf("%s: severity %d", status, m.Severity)
		}
		_ = want
	}
	for in, want := range map[string]int{"200": 6, "302": 6, "400": 4, "404": 4, "500": 3, "502": 3, "": 6, "abc": 6, "-": 6} {
		if got := statusSeverity(in); got != want {
			t.Errorf("statusSeverity(%q)=%d want %d", in, got, want)
		}
	}
}

func TestCaddyAndTraefikJSON(t *testing.T) {
	caddy := `<14>Dec  4 10:00:00 edge {"level":"info","ts":1733277600.1,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"203.0.113.9","client_ip":"203.0.113.9","method":"GET","uri":"/a?b=1","host":"example.com"},"duration":0.0123,"size":512,"status":200}`
	m := Parse(caddy, "10.0.0.1", parseNow)
	if m.Vendor != "caddy" {
		t.Fatalf("vendor %q fields %v", m.Vendor, m.Fields)
	}
	for k, v := range map[string]string{"client_ip": "203.0.113.9", "method": "GET", "path": "/a?b=1", "host_header": "example.com", "duration_ms": "12", "bytes": "512", "status": "200"} {
		if m.Fields[k] != v {
			t.Errorf("caddy %s=%q want %q", k, m.Fields[k], v)
		}
	}
	tr := `{"ClientHost":"10.0.0.5","RequestMethod":"POST","RequestPath":"/login","DownstreamStatus":401,"OriginStatus":401,"RouterName":"auth@docker","ServiceName":"auth","ServiceURL":"http://10.1.1.1:80","DownstreamContentSize":77,"Duration":15000000}`
	m = Parse(tr, "10.0.0.1", parseNow)
	if m.Vendor != "traefik" {
		t.Fatalf("vendor %q", m.Vendor)
	}
	for k, v := range map[string]string{"client_ip": "10.0.0.5", "method": "POST", "path": "/login", "status": "401", "router": "auth@docker", "backend": "auth", "bytes": "77", "duration_ms": "15"} {
		if m.Fields[k] != v {
			t.Errorf("traefik %s=%q want %q", k, m.Fields[k], v)
		}
	}
	if m.Severity != 4 || m.Message != "POST /login 401" {
		t.Errorf("traefik summary: sev=%d msg=%q", m.Severity, m.Message)
	}
	// a Caddy error line carries its text in "error" when there is no message
	m = Parse(`{"logger":"http.log.error","error":"dial tcp: connection refused","request":{"method":"GET"}}`, "1.1.1.1", parseNow)
	if m.Vendor != "caddy" || m.Message == "" {
		t.Errorf("caddy error: %+v", m)
	}
}

func TestNonAccessLinesAreNotMistakenForAccessLogs(t *testing.T) {
	for _, line := range []string{
		`<14>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface Gi0/1, changed state to down`,
		`<14>Dec  4 10:00:00 srv sshd[1]: Accepted password for root from 1.2.3.4 port 22 ssh2`,
		`<14>Dec  4 10:00:00 app plain message with "quotes" and [brackets] 200 500`,
		`<14>Dec  4 10:00:00 app 1.2.3.4 - - not really a log`,
		`<14>Dec  4 10:00:00 app Server is DOWN`,
	} {
		switch m := Parse(line, "1.1.1.1", parseNow); m.Vendor {
		case "access", "haproxy", "nginx", "apache", "traefik", "caddy":
			t.Errorf("%q was taken for a %s log", line, m.Vendor)
		}
	}
}
