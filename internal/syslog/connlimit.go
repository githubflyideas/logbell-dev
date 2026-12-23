package syslog

import (
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Connection cap for streaming receivers (TCP / TLS). TLS does not require a client certificate by default, so any host on the network can connect;
// without a cap, one client that never disconnects could exhaust file descriptors and take down the web UI and database with it.
// A device normally opens just 1 long-lived connection, so the cap is far above real need; it also covers many devices behind one egress IP (NAT).
const (
	maxStreamConns      = 2000
	maxStreamConnsPerIP = 200
)

// connLimiter caps total concurrent connections and concurrent connections per source IP.
type connLimiter struct {
	mu       sync.Mutex
	total    int
	perIP    map[string]int
	maxTotal int
	maxPerIP int
	refused  atomic.Int64
	lastLog  atomic.Int64 // unix seconds; rejection log at most once a minute, so an attack does not flood the log
}

func newConnLimiter(maxTotal, maxPerIP int) *connLimiter {
	return &connLimiter{perIP: map[string]int{}, maxTotal: maxTotal, maxPerIP: maxPerIP}
}

// acquire claims a connection slot; the returned release must be called once. ok=false means over the cap, close the connection at once.
func (l *connLimiter) acquire(ip string) (release func(), ok bool) {
	l.mu.Lock()
	if l.total >= l.maxTotal || l.perIP[ip] >= l.maxPerIP {
		l.mu.Unlock()
		n := l.refused.Add(1)
		now := time.Now().Unix()
		if last := l.lastLog.Load(); now-last >= 60 && l.lastLog.CompareAndSwap(last, now) {
			log.Printf("Syslog connection limit exceeded; refused a connection from %s (%d refused in total; limits: %d overall, %d per source)", ip, n, l.maxTotal, l.maxPerIP)
		}
		return nil, false
	}
	l.total++
	l.perIP[ip]++
	l.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			l.total--
			if l.perIP[ip]--; l.perIP[ip] <= 0 {
				delete(l.perIP, ip)
			}
			l.mu.Unlock()
		})
	}, true
}

// admit is called right after accepting a connection: over the cap it closes the connection and returns false.
func (l *connLimiter) admit(c net.Conn) (release func(), ok bool) {
	rel, ok := l.acquire(hostOf(c.RemoteAddr()))
	if !ok {
		_ = c.Close() // rejected before any data was read
	}
	return rel, ok
}
