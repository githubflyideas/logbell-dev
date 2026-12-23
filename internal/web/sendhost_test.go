package web

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func cidr(t *testing.T, s string) net.Addr {
	t.Helper()
	ip, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	n.IP = ip
	return n
}

// Only addresses another machine can send to count: no loopback, no
// link-local, no IPv6 (switch syslog configs take an IPv4 address).
func TestLANHostsFilter(t *testing.T) {
	got := lanHosts([]net.Addr{
		cidr(t, "127.0.0.1/8"), cidr(t, "::1/128"), cidr(t, "169.254.3.4/16"),
		cidr(t, "fe80::1/64"), cidr(t, "192.168.1.20/24"), cidr(t, "2001:db8::5/64"), cidr(t, "10.0.0.7/8"),
	})
	if len(got) != 2 || got[0] != "192.168.1.20" || got[1] != "10.0.0.7" {
		t.Fatalf("lanHosts = %v", got)
	}
}

// The address shown for switches to send syslog to. A person who opened
// the console on the server itself (https://localhost:8080, the address
// LogBell prints) must not be told to configure `logging host localhost`
// on a switch: that can never arrive.
func TestSendHost(t *testing.T) {
	lan := []string{"192.168.1.20", "10.0.0.7"}
	for _, c := range []struct {
		host string
		lan  []string
		want string
	}{
		{"localhost:8080", lan, "192.168.1.20"},
		{"LOCALHOST:8080", lan, "192.168.1.20"},
		{"127.0.0.1:8080", lan, "192.168.1.20"},
		{"[::1]:8080", lan, "192.168.1.20"},
		{"localhost", lan, "192.168.1.20"},
		{"192.168.1.20:8080", lan, "192.168.1.20"},
		{"10.0.0.7:8080", lan, "10.0.0.7"},                 // the address the person already uses
		{"logs.example.lan:8080", lan, "logs.example.lan"}, // a name that resolves for them
		{"localhost:8080", nil, ""},                        // no LAN address: say so, do not guess
	} {
		if got := sendHost(c.host, c.lan); got != c.want {
			t.Errorf("sendHost(%q, %v) = %q, want %q", c.host, c.lan, got, c.want)
		}
	}
}

func TestInputsCarrySendHost(t *testing.T) {
	defer func(f func() []string) { localLANHosts = f }(localLANHosts)
	localLANHosts = func() []string { return []string{"192.168.1.20"} }
	in := &Inputs{}
	in.Add(Input{Name: "syslog", Addr: ":514"})
	s := &Server{Inputs: in}
	r := httptest.NewRequest(http.MethodGet, "https://localhost:8080/api/v1/inputs", nil)
	w := httptest.NewRecorder()
	s.inputsAPI(w, r)
	var l []Input
	if err := json.Unmarshal(w.Body.Bytes(), &l); err != nil || len(l) != 1 {
		t.Fatalf("inputs: %v %s", err, w.Body)
	}
	if l[0].SendHost != "192.168.1.20" || l[0].Addr != ":514" {
		t.Fatalf("inputs = %+v", l[0])
	}
	if got := in.List()[0].SendHost; got != "" {
		t.Errorf("the shared list was changed: %q", got)
	}
}

// With no LAN address the API says nothing rather than echo localhost back;
// the page then asks for this server's IP.
func TestInputsWithoutLANNeverSayLocalhost(t *testing.T) {
	defer func(f func() []string) { localLANHosts = f }(localLANHosts)
	localLANHosts = func() []string { return nil }
	in := &Inputs{}
	in.Add(Input{Name: "syslog", Addr: ":514"})
	w := httptest.NewRecorder()
	(&Server{Inputs: in}).inputsAPI(w, httptest.NewRequest(http.MethodGet, "https://127.0.0.1:8080/api/v1/inputs", nil))
	if strings.Contains(w.Body.String(), "localhost") || strings.Contains(w.Body.String(), "127.0.0.1") || strings.Contains(w.Body.String(), "send_host") {
		t.Fatalf("inputs without a LAN address: %s", w.Body)
	}
}

// The page must take the switch-facing address from the server. The
// browser's own host is localhost whenever the console is opened on the
// server itself, so building the address from it brings the bug back.
func TestPageTakesSendHostFromServer(t *testing.T) {
	js := asset(t, "app.js")
	if strings.Contains(js, "location.hostname") {
		t.Error("app.js builds an address from location.hostname again")
	}
	for _, id := range []string{"slRun", "tlsRun"} {
		i := strings.Index(js, "$('"+id+"').textContent=")
		if i < 0 {
			t.Fatalf("%s is no longer filled in; update this test", id)
		}
		end := strings.Index(js[i:], "\n")
		if end < 0 {
			end = len(js) - i
		}
		if line := js[strings.LastIndex(js[:i], "\n")+1 : i+end]; !strings.Contains(line, "sendHostOf(") {
			t.Errorf("%s is filled without sendHostOf: %s", id, line)
		}
	}
	if !strings.Contains(js, "x.send_host") {
		t.Error("sendHostOf no longer reads send_host from /api/v1/inputs")
	}
}
