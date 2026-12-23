package notify

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"mime"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/githubflyideas/logbell/internal/rules"
	"time"
)

var alertZero = rules.Alert{}

// fakeSMTP is a minimal SMTP server recording the commands and message content it receives.
type fakeSMTP struct {
	addr     string
	mu       sync.Mutex
	cmds     []string
	data     string
	authed   string
	starttls bool // whether to advertise STARTTLS
	implicit bool // 465 style: TLS from the moment of connecting
	cert     tls.Certificate
	rejectTo string
}

func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pool
}

func startSMTP(t *testing.T, f *fakeSMTP) {
	t.Helper()
	var ln net.Listener
	var err error
	if f.implicit {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{f.cert}})
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	f.addr = ln.Addr().String()
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
}

func (f *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	r, w := bufio.NewReader(c), c
	say := func(s string) { w.Write([]byte(s + "\r\n")) }
	say("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		f.mu.Lock()
		f.cmds = append(f.cmds, line)
		f.mu.Unlock()
		switch u := strings.ToUpper(line); {
		case strings.HasPrefix(u, "EHLO"):
			say("250-fake")
			if f.starttls {
				say("250-STARTTLS")
			}
			say("250 AUTH PLAIN")
		case u == "STARTTLS":
			say("220 go ahead")
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}})
			if tc.Handshake() != nil {
				return
			}
			c, r, w = tc, bufio.NewReader(tc), tc
		case strings.HasPrefix(u, "AUTH PLAIN"):
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(line[len("AUTH PLAIN"):]))
			f.mu.Lock()
			f.authed = strings.ReplaceAll(string(raw), "\x00", "|")
			f.mu.Unlock()
			say("235 ok")
		case strings.HasPrefix(u, "MAIL FROM"):
			say("250 ok")
		case strings.HasPrefix(u, "RCPT TO"):
			if f.rejectTo != "" && strings.Contains(line, f.rejectTo) {
				say("550 no such user")
			} else {
				say("250 ok")
			}
		case u == "DATA":
			say("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.mu.Lock()
			f.data = b.String()
			f.mu.Unlock()
			say("250 queued")
		case u == "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func (f *fakeSMTP) seen(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.cmds {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

func smtpTarget(f *fakeSMTP, mode string) Target {
	return Target{Name: "s", Type: "smtp", Server: f.addr, From: "logbell@example.com", URL: "ops@example.com, noc@example.com", TLS: mode}
}

func TestSMTPStartTLSAuthAndMessage(t *testing.T) {
	cert, pool := selfSigned(t)
	f := &fakeSMTP{cert: cert, starttls: true}
	startSMTP(t, f)
	smtpRoots = pool
	t.Cleanup(func() { smtpRoots = nil })
	tg := smtpTarget(f, "starttls")
	tg.User, tg.Secret = "bot", "p@ss"
	// Newlines, forged headers, and a lone "." line smuggled into subject and body must stay mere content
	text := "[Alert] x\r\nBcc: evil@x.com\n.\nQUIT\n中文 body"
	if err := send(tg, text, alertZero); err != nil {
		t.Fatal(err)
	}
	if f.authed != "|bot|p@ss" {
		t.Fatalf("auth: %q", f.authed)
	}
	if !f.seen("RCPT TO:<ops@example.com>") || !f.seen("RCPT TO:<noc@example.com>") || f.seen("evil") {
		t.Fatalf("envelope: %q", f.cmds)
	}
	head, body, _ := strings.Cut(f.data, "\r\n\r\n")
	if strings.Contains(head, "Bcc") || strings.Count(head, "\r\nSubject:")+strings.Count("\r\n"+head, "\r\nSubject:") < 1 {
		t.Fatalf("header injection: %q", head)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(strings.TrimSpace(body), "\r\n", ""))
	if err != nil || string(raw) != text {
		t.Fatalf("body round trip: %q %v", raw, err)
	}
	var dec mime.WordDecoder
	if s, _ := dec.DecodeHeader(headerOf(head, "Subject")); strings.ContainsAny(s, "\r\n") || !strings.Contains(s, "Alert") {
		t.Fatalf("subject: %q", s)
	}
}

func headerOf(head, name string) string {
	for _, l := range strings.Split(head, "\r\n") {
		if strings.HasPrefix(l, name+": ") {
			return strings.TrimPrefix(l, name+": ")
		}
	}
	return ""
}

func TestSMTPImplicitTLSAndPlain(t *testing.T) {
	cert, pool := selfSigned(t)
	f := &fakeSMTP{cert: cert, implicit: true}
	startSMTP(t, f)
	smtpRoots = pool
	t.Cleanup(func() { smtpRoots = nil })
	if err := send(smtpTarget(f, "tls"), "hi", alertZero); err != nil || f.data == "" {
		t.Fatalf("implicit tls: %v", err)
	}
	// unencrypted internal relay, no account
	p := &fakeSMTP{}
	startSMTP(t, p)
	if err := send(smtpTarget(p, "none"), "hi", alertZero); err != nil || p.data == "" {
		t.Fatalf("plain relay: %v", err)
	}
}

func TestSMTPNeverDowngradesOrLeaksPassword(t *testing.T) {
	// Server does not advertise STARTTLS: must error, and not one byte of the password may be sent
	f := &fakeSMTP{}
	startSMTP(t, f)
	tg := smtpTarget(f, "starttls")
	tg.User, tg.Secret = "bot", "topsecret"
	err := send(tg, "x", alertZero)
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") || f.authed != "" || f.seen("AUTH") {
		t.Fatalf("downgrade: %v authed=%q", err, f.authed)
	}
	// Untrusted certificate: handshake fails, no mail sent
	cert, _ := selfSigned(t)
	g := &fakeSMTP{cert: cert, starttls: true}
	startSMTP(t, g)
	if err := send(smtpTarget(g, "starttls"), "x", alertZero); err == nil || g.data != "" {
		t.Fatalf("untrusted cert accepted: %v", err)
	}
	// Plaintext + account: PlainAuth refuses non-loopback addresses; this is loopback, so only check it is not added by default
	if err := validateSMTP(Target{Server: "x.example.com:25", From: "a@b.com", URL: "c@d.com", TLS: "bogus"}); err == nil {
		t.Fatal("bad tls mode")
	}
}

func TestSMTPRejectedRecipientAndValidation(t *testing.T) {
	f := &fakeSMTP{rejectTo: "noc@"}
	startSMTP(t, f)
	if err := send(smtpTarget(f, "none"), "x", alertZero); err == nil || !strings.Contains(err.Error(), "noc@example.com") {
		t.Fatalf("rejected rcpt: %v", err)
	}
	if err := send(Target{Type: "smtp", Server: "127.0.0.1:1", From: "a@b.com", URL: "c@d.com", TLS: "none"}, "x", alertZero); err == nil || !strings.Contains(err.Error(), "connect") {
		t.Fatalf("closed port: %v", err)
	}
	ok := Target{Name: "s", Type: "smtp", Server: "smtp.example.com:587", From: "a@b.com", URL: "c@d.com"}
	if err := Validate([]Target{ok}); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Target){
		"no port":         func(x *Target) { x.Server = "smtp.example.com" },
		"bad port":        func(x *Target) { x.Server = "smtp.example.com:99999" },
		"bad host":        func(x *Target) { x.Server = "a b.com:25" },
		"from missing @":  func(x *Target) { x.From = "logbell" },
		"from crlf":       func(x *Target) { x.From = "a@b.com\r\nBcc: x@y.com" },
		"local user rcpt": func(x *Target) { x.URL = "oncall" },
		"pipe rcpt":       func(x *Target) { x.URL = "|id" },
		"crlf user":       func(x *Target) { x.User = "a\r\nb" },
	} {
		x := ok
		mut(&x)
		if Validate([]Target{x}) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Two channels with the same recipient but different servers must not share delivery state
	a, b := ok, ok
	b.Server = "other.example.com:587"
	if Key(a) == Key(b) {
		t.Fatal("channel keys collide")
	}
}
