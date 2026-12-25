package syslog

import (
	"bufio"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
)

// Linux discards UDP packets when they arrive faster than they are read, before Logbell sees any of
// them. /proc/net/udp counts them per socket; without this the loss would be silent.
var (
	udpTables = []string{"/proc/net/udp", "/proc/net/udp6"}
	rmemMax   = "/proc/sys/net/core/rmem_max"
)

// UpdateKernelDrops refreshes Stats.KernelDropped for the UDP socket bound to addr. Systems without these tables report none.
func UpdateKernelDrops(addr net.Addr) {
	u, ok := addr.(*net.UDPAddr)
	if !ok {
		return
	}
	var n int64
	for _, p := range udpTables {
		f, err := os.Open(p)
		if err != nil {
			continue // not Linux, or no IPv6
		}
		n += udpDrops(f, u.Port)
		_ = f.Close() // read-only
	}
	Stats.KernelDropped.Store(n)
}

// udpDrops adds up the drop counters of the sockets bound to port in a /proc/net/udp table.
func udpDrops(r io.Reader, port int) int64 {
	want := strings.ToUpper(strconv.FormatInt(int64(port), 16))
	var n int64
	for sc := bufio.NewScanner(r); sc.Scan(); {
		f := strings.Fields(sc.Text()) // sl local_address rem_address ... drops
		if len(f) < 13 {
			continue
		}
		_, hexPort, ok := strings.Cut(f[1], ":")
		if !ok || strings.TrimLeft(hexPort, "0") != want {
			continue
		}
		if d, err := strconv.ParseInt(f[len(f)-1], 10, 64); err == nil {
			n += d
		}
	}
	return n
}

// warnSmallBuffer says so when the system grants less than the receive buffer asked for; it does this without an error.
func warnSmallBuffer() {
	b, err := os.ReadFile(rmemMax)
	if err != nil {
		return
	}
	if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n < udpBuffer {
		log.Printf("Note: this system limits the UDP receive buffer to %d KiB; a burst of logs can overflow it. To allow %d MiB: sysctl -w net.core.rmem_max=%d", n>>10, udpBuffer>>20, udpBuffer)
	}
}
