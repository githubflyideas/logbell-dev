package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/store"
)

type started struct {
	web    string
	data   string
	cancel context.CancelFunc
	done   chan error
}

func startRun(t *testing.T, extra ...string) *started {
	t.Helper()
	s := &started{data: filepath.Join(t.TempDir(), "data"), done: make(chan error, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	t.Cleanup(cancel)
	ready := make(chan string, 1)
	args := append([]string{"-web", "127.0.0.1:0", "-syslog", "127.0.0.1:0", "-data", s.data, "-tls", "off", "-retention", "0", "-password", "Quartz-Lantern-9921"}, extra...)
	go func() { s.done <- run(ctx, args, io.Discard, func(a string) { ready <- a }) }()
	select {
	case s.web = <-ready:
	case err := <-s.done:
		t.Fatalf("run exited before it was ready: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("run never became ready")
	}
	return s
}

func (s *started) get(t *testing.T, path string) (int, string) {
	t.Helper()
	resp, err := http.Get("http://" + s.web + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// The whole program: starts, answers probes, and on SIGTERM-equivalent exits cleanly well inside 10 seconds.
func TestRunServesAndStopsWithinTenSeconds(t *testing.T) {
	s := startRun(t)
	if code, body := s.get(t, "/api/v1/version"); code != 200 || !strings.Contains(body, `"product":"Logbell"`) {
		t.Fatalf("version: %d %s", code, body)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		code, body := s.get(t, "/readyz")
		if code == 200 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("never became ready: %d %s", code, body)
		}
		time.Sleep(50 * time.Millisecond)
	}
	start := time.Now()
	s.cancel()
	select {
	case err := <-s.done:
		if err != nil {
			t.Fatalf("clean shutdown returned an error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not exit within 10 seconds of the stop signal")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("shutdown took %v", d)
	}
	// nothing was left locked or half-written: the data directory opens again
	st, err := store.Open(s.data, 0)
	if err != nil {
		t.Fatalf("data directory unusable after shutdown: %v", err)
	}
	st.Close()
}

// An idle keep-alive connection must not hold shutdown up.
func TestShutdownIgnoresIdleConnections(t *testing.T) {
	s := startRun(t)
	conn, err := net.Dial("tcp", s.web)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")) // leaves the connection open and idle
	time.Sleep(100 * time.Millisecond)
	s.cancel()
	select {
	case <-s.done:
	case <-time.After(10 * time.Second):
		t.Fatal("an idle connection blocked shutdown")
	}
}

func TestRunRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"unknown flag", []string{"-nonsense"}, "nonsense"},
		{"bad log format", []string{"-log-format", "xml", "-data", dir}, "log-format"},
		{"web port taken", []string{"-web", busy.Addr().String(), "-syslog", "127.0.0.1:0", "-data", dir, "-tls", "off"}, "cannot listen"},
		{"data dir is a file", []string{"-data", filepath.Join(dir, "afile"), "-web", "127.0.0.1:0", "-tls", "off"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.name == "data dir is a file" {
				writeFile(t, filepath.Join(dir, "afile"), "x")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			var out bytes.Buffer
			err := run(ctx, c.args, &out, nil)
			if err == nil {
				t.Fatalf("run accepted bad input")
			}
			if !strings.Contains(err.Error()+out.String(), c.want) {
				t.Fatalf("error %q (output %q) should mention %q", err, out.String(), c.want)
			}
		})
	}
}

func TestVersionFlagPrintsAndExits(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"-version"}, &out, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "Logbell ") {
		t.Fatalf("%q", out.String())
	}
}

// The syslog listener failing at startup (port taken) takes the whole program down with a clear error instead of running half-alive.
func TestSyslogBindFailureStopsTheProgram(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err = run(ctx, []string{"-web", "127.0.0.1:0", "-syslog", busy.Addr().String(), "-data", filepath.Join(t.TempDir(), "d"), "-tls", "off", "-retention", "0"}, io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "Syslog") {
		t.Fatalf("want a Syslog listen error, got %v", err)
	}
}

func writeFile(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// First start with HTTPS on (the default): a self-signed certificate is made and reused, a random admin password is generated, and a restart on the same data works.
func TestDefaultHTTPSAndRestart(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data")
	var certs [2]string
	for i := range certs {
		ctx, cancel := context.WithCancel(context.Background())
		ready := make(chan string, 1)
		done := make(chan error, 1)
		go func() {
			done <- run(ctx, []string{"-web", "127.0.0.1:0", "-syslog", "127.0.0.1:0", "-data", data, "-retention", "0"}, io.Discard, func(a string) { ready <- a })
		}()
		var addr string
		select {
		case addr = <-ready:
		case err := <-done:
			t.Fatalf("run %d: %v", i, err)
		case <-time.After(30 * time.Second):
			t.Fatal("not ready")
		}
		hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, Timeout: 5 * time.Second} // self-signed on purpose
		resp, err := hc.Get("https://" + addr + "/api/v1/version")
		if err != nil {
			t.Fatalf("https: %v", err)
		}
		certs[i] = string(resp.TLS.PeerCertificates[0].Raw)
		// HSTS is only sent with a real certificate (upload/acme) and redirect enabled: HSTS with a self-signed cert would lock
		// the user to an untrusted certificate, and after HTTPS is turned off the browser would still refuse plaintext.
		if resp.Header.Get("Strict-Transport-Security") != "" {
			t.Error("self-signed HTTPS must not carry HSTS")
		}
		resp.Body.Close()
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("shutdown %d: %v", i, err)
		}
	}
	if certs[0] != certs[1] {
		t.Fatal("the self-signed certificate changed across restarts (browsers would re-warn every time)")
	}
}

// With -log-format json every log line (including those from the standard log package) is one JSON object.
func TestJSONLogFormat(t *testing.T) {
	old, oldErr := slog.Default(), os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w
	t.Cleanup(func() { slog.SetDefault(old); os.Stderr = oldErr })
	s := startRun(t, "-log-format", "json")
	s.cancel()
	<-s.done
	w.Close()
	b, _ := io.ReadAll(r)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) == 0 || lines[0] == "" {
		t.Fatal("no log output captured")
	}
	for _, l := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil || m["msg"] == nil || m["level"] == nil {
			t.Fatalf("not a structured log line: %q (%v)", l, err)
		}
	}
}
