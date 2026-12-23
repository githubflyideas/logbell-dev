package syslog

import (
	"testing"
	"time"
)

func TestAccessLogs(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name, line, vendor, level string
		fields                    map[string]string
	}{
		{"nginx combined via syslog", `<190>Dec  4 10:00:00 web1 nginx: 10.1.1.1 - - [04/Dec/2026:10:00:00 +0800] "GET /api/v1/x?a=1 HTTP/1.1" 502 157 "-" "curl/8.0" rt=1.503 urt="1.500" us="502"`,
			"access", "error", map[string]string{"client_ip": "10.1.1.1", "method": "GET", "path": "/api/v1/x?a=1", "status": "502", "ua": "curl/8.0", "duration_ms": "1503", "upstream_status": "502"}},
		{"apache combined file line", `10.1.1.2 - bob [04/Dec/2026:10:00:00 +0800] "POST /login HTTP/1.1" 404 0 "https://a.com/" "Mozilla/5.0"`,
			"access", "warning", map[string]string{"client_ip": "10.1.1.2", "user": "bob", "status": "404", "referer": "https://a.com/"}},
		{"traefik CLF", `10.1.1.3 - - [04/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 504 15 "-" "Go-http-client" 42 "web@docker" "http://172.17.0.5:80" 30001ms`,
			"traefik", "error", map[string]string{"status": "504", "router": "web@docker", "upstream": "http://172.17.0.5:80", "duration_ms": "30001"}},
		{"haproxy http", `<134>Dec  4 10:00:00 lb1 haproxy[123]: 10.1.1.4:51234 [04/Dec/2026:10:00:00.123] www~ app/web2 0/0/-1/-1/3002 503 217 - - SC-- 2/2/0/0/3 0/0 "GET /health HTTP/1.1"`,
			"haproxy", "error", map[string]string{"client_ip": "10.1.1.4", "frontend": "www~", "backend": "app", "server": "web2", "status": "503", "termination": "SC--", "duration_ms": "3002", "path": "/health"}},
		{"haproxy server down", `<129>Dec  4 10:00:00 lb1 haproxy[123]: Server app/web2 is DOWN, reason: Layer4 connection problem, info: "Connection refused", check duration: 0ms. 1 active and 0 backup servers left.`,
			"haproxy", "alert", map[string]string{"backend": "app", "server": "web2", "state": "down"}},
		{"nginx error log", `2026/12/04 10:00:00 [error] 1234#0: *99 connect() failed (111: Connection refused) while connecting to upstream, client: 10.1.1.5, server: a.com, request: "GET / HTTP/1.1", upstream: "http://10.0.0.8:8080/", host: "a.com"`,
			"nginx", "error", map[string]string{"client_ip": "10.1.1.5", "upstream": "http://10.0.0.8:8080/", "server": "a.com"}},
		{"apache error log", `[Thu Dec 04 10:00:00.123456 2026] [proxy:error] [pid 2222:tid 3333] (111)Connection refused: AH00957: HTTP: attempt to connect to 10.0.0.9:8080 (backend) failed [client 10.1.1.6:5555]`,
			"apache", "error", map[string]string{"client_ip": "10.1.1.6"}},
		{"caddy json", `{"level":"error","ts":1764813600.1,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"10.1.1.7","client_ip":"10.1.1.7","method":"GET","host":"a.com","uri":"/x"},"duration":2.5,"size":0,"status":502}`,
			"caddy", "error", map[string]string{"client_ip": "10.1.1.7", "method": "GET", "path": "/x", "status": "502", "duration_ms": "2500"}},
		{"traefik json", `{"ClientHost":"10.1.1.8","RequestMethod":"GET","RequestPath":"/y","DownstreamStatus":429,"OriginStatus":0,"Duration":1200000,"RouterName":"api@file","ServiceName":"api@file"}`,
			"traefik", "warning", map[string]string{"client_ip": "10.1.1.8", "status": "429", "duration_ms": "1"}},
	}
	for _, c := range cases {
		m := Parse(c.line, "10.0.0.1", now)
		if m.Vendor != c.vendor || m.Level != c.level || !m.Known {
			t.Errorf("%s: vendor=%q level=%q known=%v, want %q %q (msg=%q fields=%v)", c.name, m.Vendor, m.Level, m.Known, c.vendor, c.level, m.Message, m.Fields)
		}
		for k, v := range c.fields {
			if m.Fields[k] != v {
				t.Errorf("%s: %s=%q, want %q (all fields %v)", c.name, k, m.Fields[k], v, m.Fields)
			}
		}
	}
}
