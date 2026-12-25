package syslog

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// testCA generates a CA and a certificate it issues (server or client).
func testCA(t *testing.T) (caPEM []byte, sign func(cn string, server bool) tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	sign = func(cn string, server bool) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		usage := x509.ExtKeyUsageClientAuth
		if server {
			usage = x509.ExtKeyUsageServerAuth
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, _ := x509.MarshalECPrivateKey(key)
		cert, err := tls.X509KeyPair(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	return caPEM, sign
}

func collectPipeline() (*Pipeline, chan Message) {
	ch := make(chan Message, 16)
	return NewPipeline(func(m Message) { ch <- m }), ch
}

func recv(t *testing.T, ch chan Message) Message {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for log")
		return Message{}
	}
}

// TestServeTLSRoundTrip receives both length-prefix and newline framing; source is the IP, Input=tls.
func TestServeTLSRoundTrip(t *testing.T) {
	caPEM, sign := testCA(t)
	cfg, err := ServerTLSConfig(sign("localhost", true), "", false)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, ch := collectPipeline()
	defer p.Close()
	serveUntilEnd(t, cancel, func() { ServeTLS(ctx, ln, p) })

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	line := "<187>Dec  4 10:00:01 core-sw1 %LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down"
	fmt.Fprintf(conn, "%d %s", len(line), line) // RFC 6587 length prefix
	m := recv(t, ch)
	if m.Input != "tls" || m.Source != "127.0.0.1" || !m.HasEvent("port_down") {
		t.Fatalf("msg=%+v events=%v", m, m.Events)
	}
	fmt.Fprintln(conn, line) // newline-separated
	if m = recv(t, ch); m.Input != "tls" {
		t.Fatalf("newline framing: %+v", m)
	}
	if !Stats.TLSUp.Load() {
		t.Fatal("TLSUp must be true")
	}
}

// serveUntilEnd runs a server and lets the test end only after it has stopped: later tests change
// timeouts its connections read.
func serveUntilEnd(t *testing.T, cancel func(), serve func()) {
	stopped := make(chan struct{})
	go func() { serve(); close(stopped) }()
	t.Cleanup(func() { cancel(); <-stopped })
}

// TestServeTLSMTLS with client certificates required: no certificate cannot connect; with one it connects and the source shows the certificate device name.
func TestServeTLSMTLS(t *testing.T) {
	caPEM, sign := testCA(t)
	cfg, err := ServerTLSConfig(sign("localhost", true), string(caPEM), true)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, ch := collectPipeline()
	defer p.Close()
	serveUntilEnd(t, cancel, func() { ServeTLS(ctx, ln, p) })

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	// no client certificate: the handshake must fail (surfacing on write or read)
	bad, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "localhost"})
	if err == nil {
		bad.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprintln(bad, "<13>Dec  4 10:00:01 x app: hi")
		buf := make([]byte, 1)
		if _, err := bad.Read(buf); err == nil {
			t.Fatal("no client certificate must not connect")
		}
		bad.Close()
	}
	// with a client certificate: source = certificate DNS name
	good, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "localhost",
		Certificates: []tls.Certificate{sign("core-sw9", false)}})
	if err != nil {
		t.Fatal(err)
	}
	defer good.Close()
	fmt.Fprintln(good, "<13>Dec  4 10:00:01 core-sw9 app: hello tls")
	m := recv(t, ch)
	if m.Source != "core-sw9" || m.Input != "tls" {
		t.Fatalf("source=%q input=%q", m.Source, m.Input)
	}
}

// TestTLSPortConflictDegrades: when the port is taken, the Listen failure can be degraded by the caller and UDP/TCP are unaffected (here only that the error is obtainable).
func TestTLSPortConflictDegrades(t *testing.T) {
	_, sign := testCA(t)
	cfg, _ := ServerTLSConfig(sign("localhost", true), "", false)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err := tls.Listen("tcp", ln.Addr().String(), cfg); err == nil {
		t.Fatal("second listen on same port must fail")
	}
	// UDP/TCP on the same host can still bind
	pc, tcpLn, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc.Close()
	tcpLn.Close()
}

func TestTLSAddrAndFingerprint(t *testing.T) {
	cases := map[string]string{":514": ":6514", "0.0.0.0:5514": "0.0.0.0:6514", "127.0.0.1:514": "127.0.0.1:6514", "[::1]:514": "[::1]:6514", "bad": ":6514"}
	for in, want := range cases {
		if got := TLSAddr(in); got != want {
			t.Errorf("TLSAddr(%q)=%q want %q", in, got, want)
		}
	}
	_, sign := testCA(t)
	fp := CertFingerprint(sign("localhost", true))
	if len(strings.Split(fp, ":")) != 32 {
		t.Errorf("fingerprint=%q", fp)
	}
	if CertFingerprint(tls.Certificate{}) != "" {
		t.Error("empty certificate fingerprint must be empty")
	}
	if _, err := ServerTLSConfig(sign("localhost", true), "not pem", true); err == nil {
		t.Error("invalid CA with client certificate required must error")
	}
	cfg, err := ServerTLSConfig(sign("localhost", true), "", false)
	if err != nil || cfg.MinVersion != tls.VersionTLS12 || cfg.ClientAuth != tls.NoClientCert {
		t.Errorf("cfg=%+v err=%v", cfg, err)
	}
	// peerIdentity returns empty for a plain connection
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if peerIdentity(c1) != "" {
		t.Error("non-TLS connection identity must be empty")
	}
}

// timeoutListener fails the first Accept with a transient timeout error, then behaves normally.
type timeoutListener struct {
	net.Listener
	mu    sync.Mutex
	fails int
}

type acceptTimeoutError struct{}

func (acceptTimeoutError) Error() string   { return "accept: resource temporarily unavailable" }
func (acceptTimeoutError) Timeout() bool   { return true }
func (acceptTimeoutError) Temporary() bool { return true }

func (l *timeoutListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.fails > 0 {
		l.fails--
		l.mu.Unlock()
		return nil, acceptTimeoutError{}
	}
	l.mu.Unlock()
	return l.Listener.Accept()
}

// TestServeTLSTransientAcceptTimeoutKeepsListening: a transient Accept timeout must not stop the TLS receiver.
func TestServeTLSTransientAcceptTimeoutKeepsListening(t *testing.T) {
	caPEM, sign := testCA(t)
	cfg, err := ServerTLSConfig(sign("localhost", true), "", false)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	fl := &timeoutListener{Listener: ln, fails: 2}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, ch := collectPipeline()
	defer p.Close()
	done := make(chan struct{})
	go func() { ServeTLS(ctx, fl, p); close(done) }()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintln(conn, "<13>Dec  4 10:00:01 core-sw1 app: after timeout")
	if m := recv(t, ch); m.Input != "tls" {
		t.Fatalf("msg=%+v", m)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ServeTLS did not return after cancel")
	}
}

// TestServeTLSIdleConnectionIsDropped: a TLS connection that sends nothing within the idle timeout is closed by the server.
func TestServeTLSIdleConnectionIsDropped(t *testing.T) {
	old := streamIdleTimeout
	streamIdleTimeout = 300 * time.Millisecond
	stopped := make(chan struct{})
	defer func() {
		<-stopped // the server goroutines must be done before the shared timeout is restored
		streamIdleTimeout = old
	}()

	caPEM, sign := testCA(t)
	cfg, err := ServerTLSConfig(sign("localhost", true), "", false)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, _ := collectPipeline()
	defer p.Close()
	go func() { ServeTLS(ctx, ln, p); close(stopped) }()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("idle TLS connection must be closed by the server")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("idle TLS connection was not dropped within the idle timeout")
	}
}
