package web

import (
	"net"
	"net/http"
	"strings"
)

// LANHosts returns this machine IPv4 addresses reachable from other machines on the LAN (at most 5),
// used for the startup hint and for "where should switches send logs".
func LANHosts() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	return lanHosts(addrs)
}

// localLANHosts can be replaced in tests.
var localLANHosts = LANHosts

func lanHosts(addrs []net.Addr) []string {
	var out []string
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.To4() == nil || n.IP.IsLoopback() || n.IP.IsLinkLocalUnicast() || n.IP.IsUnspecified() {
			continue
		}
		if out = append(out, n.IP.String()); len(out) == 5 {
			break
		}
	}
	return out
}

// sendHost is the address switches should use for syslog. When the browser opened the console via localhost
// (operating on the server itself), substitute this machine LAN address: a switch told localhost would never be heard from.
// With no usable LAN address, return empty and let the page prompt for this machine IP instead of guessing.
func sendHost(requestHost string, lan []string) string {
	h := requestHost
	if host, _, err := net.SplitHostPort(requestHost); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	loopback := strings.EqualFold(h, "localhost")
	if ip := net.ParseIP(h); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		loopback = true
	}
	if !loopback {
		return h
	}
	if len(lan) == 0 {
		return ""
	}
	return lan[0]
}

func (s *Server) inputsAPI(w http.ResponseWriter, r *http.Request) {
	l := s.Inputs.List()
	h := sendHost(r.Host, localLANHosts())
	for i := range l {
		l[i].SendHost = h
	}
	writeJSON(w, l)
}
