package main

import (
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// freeSyslogAddr finds a local address whose port is free for both UDP and
// TCP. Windows reserves port ranges per protocol (Hyper-V and WSL), so a port
// the OS hands out for UDP can be refused for TCP, and retrying the OS's own
// choice may keep hitting a reserved run. Each try therefore draws a fresh
// port from the unprivileged range and checks both protocols on it.
func freeSyslogAddr(t *testing.T) string {
	t.Helper()
	var last error
	for i := 0; i < 200; i++ {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(10000+rand.Intn(50000)))
		p, err := net.ListenPacket("udp", addr)
		if err != nil {
			last = err
			continue
		}
		l, err := net.Listen("tcp", addr)
		p.Close()
		if err == nil {
			l.Close()
			return addr
		}
		last = err
	}
	t.Fatalf("no port free for both UDP and TCP after 200 tries: %v", last)
	return ""
}

// Central collection in place of rsyslog: each received log is written in real time, by source IP, to
// hosts/<IP>/<today>.log, verbatim (including the device's own time and hostname); after shutdown the file is complete, and health checks cover disk and archive.
func TestReceivedLogsAreWrittenToPerDeviceFiles(t *testing.T) {
	addr := freeSyslogAddr(t)
	s := startRun(t, "-syslog", addr)
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	lines := []string{
		"<187>Dec 10 08:00:01 SW-Core-01 %%01IFNET/4/IF_STATE(l)[1]:Interface GigabitEthernet0/0/1 has turned into DOWN state.",
		"<190>Dec 10 08:00:02 SW-Core-01 user admin login failed from 10.2.2.20.",
	}
	for _, l := range lines {
		c.Write([]byte(l))
	}
	file := filepath.Join(s.data, "hosts", "127.0.0.1", time.Now().Format("2006-01-02")+".log")
	deadline := time.Now().Add(10 * time.Second)
	var got string
	for time.Now().Before(deadline) {
		b, _ := os.ReadFile(file)
		if got = string(b); strings.Count(got, "\n") == len(lines) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, l := range lines {
		if !strings.Contains(got, " 127.0.0.1 "+l+"\n") {
			t.Fatalf("archive file missing original line %q:\n%s", l, got)
		}
	}
	if code, body := s.get(t, "/healthz"); code != 200 || !strings.Contains(body, `"name":"disk"`) || !strings.Contains(body, `"name":"archive"`) {
		t.Fatalf("health check should include disk and archive: %d %s", code, body)
	}
	s.cancel()
	if err := <-s.done; err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(file); string(b) != got {
		t.Fatalf("file should be complete and unchanged after shutdown:\n%s", b)
	}
}
