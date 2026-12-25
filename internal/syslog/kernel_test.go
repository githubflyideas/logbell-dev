package syslog

import (
	"bytes"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const udpTable = `   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  101: 00000000:0202 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 21862 2 0000000000000000 41
  102: 0100007F:0202 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 21863 2 0000000000000000 1
  103: 00000000:1202 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 21864 2 0000000000000000 900
  104: garbage
`

func TestKernelDropsAreCounted(t *testing.T) {
	if n := udpDrops(strings.NewReader(udpTable), 514); n != 42 {
		t.Fatalf("port 514 lost %d, want 42", n)
	}
	if n := udpDrops(strings.NewReader(udpTable), 515); n != 0 {
		t.Fatalf("another port: %d", n)
	}
	dir := t.TempDir()
	v4 := filepath.Join(dir, "udp")
	if err := os.WriteFile(v4, []byte(udpTable), 0o600); err != nil {
		t.Fatal(err)
	}
	old := udpTables
	udpTables = []string{v4, filepath.Join(dir, "udp6-missing")}
	defer func() { udpTables = old; Stats.KernelDropped.Store(0) }()
	UpdateKernelDrops(&net.TCPAddr{Port: 514})
	if n := Stats.KernelDropped.Load(); n != 0 {
		t.Fatalf("only UDP sockets are looked up: %d", n)
	}
	UpdateKernelDrops(&net.UDPAddr{Port: 514})
	if n := Stats.KernelDropped.Load(); n != 42 {
		t.Fatalf("counted %d", n)
	}
}

func TestSmallReceiveBufferIsReported(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	old := rmemMax
	defer func() { log.SetOutput(os.Stderr); rmemMax = old }()
	rmemMax = filepath.Join(t.TempDir(), "rmem_max")
	warnSmallBuffer() // unknown: say nothing
	for value, want := range map[string]bool{"212992\n": true, "16777216\n": false, "x": false} {
		if err := os.WriteFile(rmemMax, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		warnSmallBuffer()
		if got := strings.Contains(out.String(), "net.core.rmem_max=16777216"); got != want {
			t.Fatalf("%q: %q", value, out.String())
		}
	}
}
