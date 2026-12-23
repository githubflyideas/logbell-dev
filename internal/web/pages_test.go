package web

import (
	"bufio"
	"context"
	"crypto/tls"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// TestRuleTesterAndUsers walks through the rule tester and account management APIs.
func TestRuleTesterAndUsers(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)

	// Rule tester: test a Cisco port-down line against the current rules
	code, m := c.do("POST", "/api/v1/rules/test", `{"line":"<187>Dec  5 10:00:00 sw1 %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down"}`)
	if code != 200 || m["parsed"] == nil {
		t.Fatalf("rule tester: %d %v", code, m)
	}
	hits, _ := m["hits"].([]any)
	if len(hits) == 0 {
		t.Fatal("default rules should match port down")
	}
	if code, _ := c.do("POST", "/api/v1/rules/test", `{"line":"x","rules":[{"name":""}]}`); code != 400 {
		t.Fatalf("invalid rule: %d", code)
	}

	// Accounts: create, change role, cannot delete yourself, delete
	if code, m := c.do("POST", "/api/v1/users", `{"name":"ops1","role":"operator","password":"Night-Shift-2026x"}`); code != 200 {
		t.Fatalf("create: %d %v", code, m)
	}
	if code, _ := c.do("PUT", "/api/v1/users", `{"name":"ops1","role":"viewer"}`); code != 200 {
		t.Fatalf("change role: %d", code)
	}
	if code, _ := c.do("PUT", "/api/v1/users", `{"name":"admin","role":"viewer"}`); code != 400 {
		t.Fatalf("lowering your own privileges: %d", code)
	}
	if code, _ := c.do("DELETE", "/api/v1/users?name=admin", ""); code != 400 {
		t.Fatalf("deleting yourself: %d", code)
	}
	if code, _ := c.do("DELETE", "/api/v1/users?name=ops1", ""); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	if code, _ := c.do("POST", "/api/v1/users", `{"name":"x","role":"king","password":"Whatever-2026-pass"}`); code != 400 {
		t.Fatalf("invalid role: %d", code)
	}
}

// TestLiveStream: live log push; after login, logs processed by the pipeline arrive.
func TestLiveStream(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", e.srv.URL+"/api/v1/stream", nil)
	resp, err := c.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("stream: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		e.st.Add(syslog.Parse("<190>Dec  5 10:00:00 sw9 live stream check", "10.0.0.9", time.Now()))
	}()
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		if strings.Contains(sc.Text(), "live stream check") {
			return
		}
	}
	t.Fatal("no push received")
}

func TestSelfSignedCert(t *testing.T) {
	dir := t.TempDir()
	cert, key, err := SelfSigned(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		t.Fatalf("certificate unusable: %v", err)
	}
	if fi, _ := os.Stat(key); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("private key permissions %v", fi.Mode().Perm())
	}
	// The second call reuses the existing certificate
	cert2, _, err := SelfSigned(dir)
	if err != nil || cert2 != cert {
		t.Fatalf("regenerated: %v", err)
	}
	if TLSConfig().MinVersion < tls.VersionTLS12 {
		t.Fatal("TLS minimum version too low")
	}
}

func TestInputsList(t *testing.T) {
	var nilIn *Inputs
	if len(nilIn.List()) != 0 {
		t.Fatal("nil")
	}
	in := &Inputs{}
	in.Add(Input{Name: "syslog", Addr: ":514"})
	i := in.Add(Input{Name: "syslog", Addr: ":1514"})
	in.Fail(i, "address in use")
	in.Fail(99, "ignored")
	l := in.List()
	if len(l) != 2 || l[1].Detail != "address in use" {
		t.Fatalf("%+v", l)
	}
}
