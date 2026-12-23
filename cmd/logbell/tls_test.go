package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/settings"
	"github.com/githubflyideas/logbell/internal/syslog"
	"github.com/githubflyideas/logbell/internal/web"
)

func tlsTestSetup(t *testing.T, set *settings.SyslogTLS) (*settings.Store, *syslog.Pipeline, chan syslog.Message, string) {
	t.Helper()
	dir := t.TempDir()
	cfg, err := settings.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if set != nil {
		if err := cfg.SetSyslogTLS(*set); err != nil {
			t.Fatal(err)
		}
	}
	ch := make(chan syslog.Message, 4)
	pipe := syslog.NewPipeline(func(m syslog.Message) { ch <- m })
	t.Cleanup(pipe.Close)
	return cfg, pipe, ch, dir
}

// TestStartSyslogTLSDefault: enabled by default - a self-signed certificate is generated automatically, its fingerprint recorded, and a TLS client can send logs in.
func TestStartSyslogTLSDefault(t *testing.T) {
	// find a free port and put it in settings, to avoid clashing with this machine's 6514
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	cfg, pipe, ch, dir := tlsTestSetup(t, &settings.SyslogTLS{Addr: addr})
	inputs := &web.Inputs{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startSyslogTLS(ctx, cfg, dir, "127.0.0.1:514", "", "", pipe, inputs)
	list := inputs.List()
	if len(list) != 1 || list[0].Detail != "" || list[0].Fingerprint == "" || list[0].Addr != addr {
		t.Fatalf("inputs=%+v", list)
	}
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test self-signed
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	line := "<13>Dec  4 10:00:01 sw1 app: hello over tls"
	fmt.Fprintln(conn, line)
	select {
	case m := <-ch:
		if m.Input != "tls" || m.Message != "hello over tls" {
			t.Fatalf("msg=%+v", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no TLS log received")
	}
}

// TestStartSyslogTLSDisabled: when disabled, nothing listens and the status plainly says disabled.
func TestStartSyslogTLSDisabled(t *testing.T) {
	cfg, pipe, _, dir := tlsTestSetup(t, &settings.SyslogTLS{Disabled: true})
	inputs := &web.Inputs{}
	startSyslogTLS(context.Background(), cfg, dir, ":514", "", "", pipe, inputs)
	list := inputs.List()
	if len(list) != 1 || list[0].Addr != "" || list[0].Detail == "" {
		t.Fatalf("inputs=%+v", list)
	}
}

// TestStartSyslogTLSPortConflict: a taken port degrades only this path - no panic, no exit, and the status states the reason.
func TestStartSyslogTLSPortConflict(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg, pipe, _, dir := tlsTestSetup(t, &settings.SyslogTLS{Addr: ln.Addr().String()})
	inputs := &web.Inputs{}
	startSyslogTLS(context.Background(), cfg, dir, ":514", "", "", pipe, inputs)
	list := inputs.List()
	if len(list) != 1 || list[0].Detail == "" {
		t.Fatalf("port conflict should record the failure reason: %+v", list)
	}
}

// TestStartSyslogTLSBadCA: corrupt mTLS CA content (e.g. the config file was hand-edited past save-time validation) degrades; it must not silently let clients through.
func TestStartSyslogTLSBadCA(t *testing.T) {
	cfg, pipe, _, dir := tlsTestSetup(t, nil)
	// inject a bad CA directly, simulating a hand-edited config file
	bad := settings.SyslogTLS{Addr: "127.0.0.1:16514", RequireClient: true, ClientCA: "-----BEGIN CERTIFICATE-----\nnot-base64!!\n-----END CERTIFICATE-----"}
	if err := cfg.SetSyslogTLS(bad); err != nil {
		t.Fatal(err)
	}
	inputs := &web.Inputs{}
	startSyslogTLS(context.Background(), cfg, dir, ":514", "", "", pipe, inputs)
	list := inputs.List()
	if len(list) != 1 || list[0].Detail == "" {
		t.Fatalf("bad CA should degrade and be recorded: %+v", list)
	}
}
