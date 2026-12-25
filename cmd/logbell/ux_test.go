package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/web"
)

// The first screen of -h first explains starting with no flags, lists flags grouped, and covers environment variables.
func TestHelpLeadsWithZeroParameters(t *testing.T) {
	var out bytes.Buffer
	err := run(context.Background(), []string{"-h"}, &out, nil)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("-h should return ErrHelp, got %v", err)
	}
	s := out.String()
	for _, want := range []string{"starts without any option", "./logbell", "Common options", "Advanced options",
		"-web", "-syslog", "-retention", "LOGBELL_RETENTION", "setcap", "configured in the console"} {
		if !strings.Contains(s, want) {
			t.Errorf("help should mention %q:\n%s", want, s)
		}
	}
	if strings.Index(s, "without any flags") > strings.Index(s, "Common options") {
		t.Errorf("zero-parameter path must come before the flag list:\n%s", s)
	}
}

// Bad flags are rejected before opening the data directory or creating accounts, leaving no half-finished state.
func TestBadOptionsFailBeforeTouchingData(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"positional", []string{"start"}, "positional arguments are not accepted"},
		{"positional hides flags", []string{"start", "-web", ":18080"}, "positional arguments are not accepted"},
		{"bad tls mode", []string{"-tls", "bogus"}, "-tls accepts only"},
		{"tls cert without files", []string{"-tls", "cert"}, "-cert and -key"},
		{"cert without key", []string{"-cert", "x.pem"}, "together"},
		{"cert file missing", []string{"-tls", "cert", "-cert", "nope.pem", "-key", "nope.key"}, "cannot be opened"},
		{"negative retention", []string{"-retention", "-5"}, "must not be negative"},
		{"syslog port out of range", []string{"-syslog", ":99999"}, "out of range"},
		{"web addr malformed", []string{"-web", "notanaddr"}, "malformed"},
		{"http conflicts tls cert", []string{"-http", "-tls", "cert"}, "conflict"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			data := filepath.Join(t.TempDir(), "data")
			args := append(append([]string{}, c.args...), "-data", data)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := run(ctx, args, io.Discard, nil)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error mentioning %q, got %v", c.want, err)
			}
			if _, err := os.Stat(data); !os.IsNotExist(err) {
				t.Fatalf("bad options must not create the data directory, stat err=%v", err)
			}
		})
	}
}

func TestRetentionEnvMustBeANumber(t *testing.T) {
	t.Setenv("LOGBELL_RETENTION", "abc")
	err := run(context.Background(), []string{"-data", filepath.Join(t.TempDir(), "d")}, io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "LOGBELL_RETENTION") {
		t.Fatalf("want LOGBELL_RETENTION error, got %v", err)
	}
}

// Listen-failure errors must be actionable: a privileged port gives three ways out; a taken port gives a way to move ports.
func TestListenErrSaysWhatToDoNext(t *testing.T) {
	perm := listenErr("Syslog", ":514", fmt.Errorf("listen udp :514: %w", syscall.EACCES))
	for _, want := range []string{"privileged port", "setcap", "-syslog :5514"} {
		if !strings.Contains(perm.Error(), want) {
			t.Errorf("permission error should mention %q: %v", want, perm)
		}
	}
	busy := listenErr("web console", ":8080", fmt.Errorf("listen tcp :8080: %w", syscall.EADDRINUSE))
	if !strings.Contains(busy.Error(), "in use") || !strings.Contains(busy.Error(), "-web :18080") {
		t.Errorf("in-use error should say how to move: %v", busy)
	}
	// Syslog 514 taken: most likely this machine's rsyslog; say directly how to turn off its remote reception
	for _, addr := range []string{":514", "0.0.0.0:514", ":6514"} {
		if runtime.GOOS == "windows" {
			break // no rsyslog on Windows; take the generic hint
		}
		rs := listenErr("Syslog", addr, fmt.Errorf("listen udp %s: %w", addr, syscall.EADDRINUSE)).Error()
		for _, want := range []string{"rsyslog", "imudp", "systemctl restart rsyslog", "-syslog :5514", "ss -lunp"} {
			if !strings.Contains(rs, want) {
				t.Errorf("%s in-use hint is missing %q: %s", addr, want, rs)
			}
		}
	}
	if s := listenErr("Syslog", ":5514", fmt.Errorf("x: %w", syscall.EADDRINUSE)).Error(); strings.Contains(s, "rsyslog") {
		t.Errorf("another taken port must not guess rsyslog: %s", s)
	}
	if s := listenErr("web console", ":514", fmt.Errorf("x: %w", syscall.EADDRINUSE)).Error(); strings.Contains(s, "rsyslog") {
		t.Errorf("web port taken must not mention rsyslog: %s", s)
	}
	other := listenErr("Syslog", ":514", errors.New("boom"))
	if !strings.Contains(other.Error(), "cannot listen on Syslog :514") {
		t.Errorf("generic error keeps context: %v", other)
	}
}

// When the Syslog port is taken, error out directly without first creating an admin or printing a temporary password.
func TestSyslogBindFailurePrintsNoTempPassword(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(old)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err = run(ctx, []string{"-web", "127.0.0.1:0", "-syslog", busy.Addr().String(),
		"-data", filepath.Join(t.TempDir(), "d"), "-tls", "off", "-retention", "0"}, io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("want an in-use error with a remedy, got %v", err)
	}
	if strings.Contains(logs.String(), "temporary password") || strings.Contains(logs.String(), "started") {
		t.Fatalf("failed start must not look successful:\n%s", logs.String())
	}
}

// The first start points to the temporary password only when it printed one.
func TestFirstStartNamesATemporaryPasswordOnlyIfItMadeOne(t *testing.T) {
	webTLS, err := web.NewWebTLSManager(t.TempDir(), nil, false, "")
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(old)
	for password, want := range map[string]bool{"": true, "Given-Pass-11!": false} {
		logs.Reset()
		logStarted(options{user: "root1", password: password, httpAddr: "127.0.0.1:8080", listen: "127.0.0.1:514", dataDir: t.TempDir()}, webTLS, true)
		if got := logs.String(); !strings.Contains(got, "sign in as root1") || strings.Contains(got, "temporary password") != want {
			t.Errorf("password %q: a temporary password is mentioned should be %v:\n%s", password, want, got)
		}
	}
}

func TestCheckAddr(t *testing.T) {
	for _, ok := range []string{":514", "127.0.0.1:0", "0.0.0.0:5514", "[::1]:8080"} {
		if err := checkAddr("syslog", ok); err != nil {
			t.Errorf("%q should be accepted: %v", ok, err)
		}
	}
	for _, bad := range []string{"514", ":99999", ":", "host:port!", ""} {
		if err := checkAddr("syslog", bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

// Startup hint addresses must be usable: besides localhost for this machine, give an address other LAN
// computers can open; the receiver address for switches is this machine's IP, not localhost.
func TestStartupAddressesReachableFromLAN(t *testing.T) {
	lan := []string{"192.168.1.20", "10.0.0.7"}
	urls := consoleURLs(":8080", true, lan)
	want := []string{"https://localhost:8080", "https://192.168.1.20:8080", "https://10.0.0.7:8080"}
	if strings.Join(urls, " ") != strings.Join(want, " ") {
		t.Errorf("consoleURLs = %v, want %v", urls, want)
	}
	if got := consoleURLs("127.0.0.1:8080", false, lan); len(got) != 1 || got[0] != "http://127.0.0.1:8080" {
		t.Errorf("a specific listen address is shown as is: %v", got)
	}
	for _, c := range []struct {
		listen string
		lan    []string
		want   string
	}{
		{":514", lan, "192.168.1.20:514"},
		{"0.0.0.0:5514", lan, "192.168.1.20:5514"},
		{"10.0.0.7:514", lan, "10.0.0.7:514"},
		{":514", nil, "port 514 of this host's IP"},
	} {
		if got := syslogTarget(c.listen, c.lan); got != c.want {
			t.Errorf("syslogTarget(%q, %v) = %q, want %q", c.listen, c.lan, got, c.want)
		}
	}
}
