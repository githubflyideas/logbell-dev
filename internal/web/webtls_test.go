package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/settings"
)

// makeCert makes a test certificate (ECDSA or RSA, with given validity and SANs).
func makeCert(t *testing.T, rsaBits int, notBefore, notAfter time.Time, dns []string) (certPEM, keyPEM []byte) {
	t.Helper()
	var pub, priv any
	if rsaBits > 0 {
		k, err := rsa.GenerateKey(rand.Reader, rsaBits)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv = &k.PublicKey, k
	} else {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv = &k.PublicKey, k
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{CommonName: "test"}, NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: dns}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kb, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
	return certPEM, keyPEM
}

func startManagerServer(t *testing.T, m *WebTLSManager) (addr string, cleanup func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.HSTS() && r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		fmt.Fprint(w, "hello")
	}), ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(m.Listener(ln))
	return ln.Addr().String(), func() { srv.Close() }
}

func httpsClient() *http.Client {
	return &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // test self-signed
		Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func plainClient() *http.Client {
	return &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func getBody(t *testing.T, c *http.Client, url string) (int, http.Header, string) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

// TestWebTLSHotSwitch: same-port hot switching self -> off -> upload, without restarting the listener.
func TestWebTLSHotSwitch(t *testing.T) {
	dir := t.TempDir()
	store, err := settings.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewWebTLSManager(dir, nil, false, "") // no saved settings = self-signed by default
	if err != nil {
		t.Fatal(err)
	}
	if m.Current().Mode != "self" || !m.HTTPS() {
		t.Fatalf("default should be self-signed HTTPS: %+v", m.Current())
	}
	addr, cleanup := startManagerServer(t, m)
	defer cleanup()

	if code, _, body := getBody(t, httpsClient(), "https://"+addr+"/"); code != 200 || body != "hello" {
		t.Fatalf("self-signed HTTPS should work: %d %q", code, body)
	}
	// Plain HTTP to the HTTPS port (self does not redirect by default): explanation page
	if code, _, body := getBody(t, plainClient(), "http://"+addr+"/"); code != 400 || !strings.Contains(body, "https://") {
		t.Fatalf("plain HTTP should get the explanation page: %d %q", code, body)
	}
	// Switch to off: plain HTTP works, HTTPS is refused with an explanation
	if err := m.ApplyAndSave(store, settings.WebTLS{Mode: "off"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if code, _, body := getBody(t, plainClient(), "http://"+addr+"/"); code != 200 || body != "hello" {
		t.Fatalf("plain HTTP should work after off: %d %q", code, body)
	}
	if _, err := httpsClient().Get("https://" + addr + "/"); err == nil {
		t.Fatal("HTTPS should fail after off")
	}
	if store.Get().WebTLS == nil || store.Get().WebTLS.Mode != "off" {
		t.Fatal("settings should be persisted as off")
	}
	// Switch to upload + redirect: HTTPS works with HSTS, plain HTTP gets 308
	certPEM, keyPEM := makeCert(t, 0, time.Now().Add(-time.Hour), time.Now().AddDate(1, 0, 0), []string{"localhost"})
	if err := m.ApplyAndSave(store, settings.WebTLS{Mode: "upload", Redirect: true}, certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	code, hdr, _ := getBody(t, httpsClient(), "https://"+addr+"/")
	if code != 200 || hdr.Get("Strict-Transport-Security") == "" {
		t.Fatalf("upload+redirect should send HSTS: %d %v", code, hdr)
	}
	code, hdr, _ = getBody(t, plainClient(), "http://"+addr+"/x?y=1")
	if code != 308 || hdr.Get("Location") != "https://"+addr+"/x?y=1" {
		t.Fatalf("plain HTTP should 308-redirect: %d %q", code, hdr.Get("Location"))
	}
	// Uploaded files land on disk, key 0600; after a restart (new manager reading saved settings) it is still upload
	if fi, err := os.Stat(filepath.Join(dir, "web-tls-upload.key")); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("uploaded private key permissions should be 0600: %v %v", fi, err)
	}
	m2, err := NewWebTLSManager(dir, store.Get().WebTLS, false, "")
	if err != nil || m2.Current().Mode != "upload" {
		t.Fatalf("should restore upload after restart: %v %+v", err, m2.Current())
	}
	// Switch back to self: no HSTS
	if err := m.ApplyAndSave(store, settings.WebTLS{Mode: "self"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if m.HSTS() {
		t.Fatal("self must not send HSTS")
	}
}

// TestWebTLSUploadValidation: expired / not-yet-valid / weak RSA / mismatched uploads are rejected and not written to disk; a missing SAN only warns.
func TestWebTLSUploadValidation(t *testing.T) {
	dir := t.TempDir()
	store, _ := settings.Open(dir)
	m, err := NewWebTLSManager(dir, nil, false, "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	good, goodKey := makeCert(t, 0, now.Add(-time.Hour), now.AddDate(1, 0, 0), []string{"localhost"})
	expired, expiredKey := makeCert(t, 0, now.AddDate(-2, 0, 0), now.Add(-time.Hour), []string{"localhost"})
	future, futureKey := makeCert(t, 0, now.AddDate(0, 1, 0), now.AddDate(1, 0, 0), []string{"localhost"})
	weak, weakKey := makeCert(t, 1024, now.Add(-time.Hour), now.AddDate(1, 0, 0), []string{"localhost"})
	noSAN, noSANKey := makeCert(t, 0, now.Add(-time.Hour), now.AddDate(1, 0, 0), nil)
	for _, tc := range []struct {
		name      string
		cert, key []byte
		wantErr   string
	}{
		{"expired", expired, expiredKey, "expired"},
		{"not yet valid", future, futureKey, "not yet valid"},
		{"weak RSA", weak, weakKey, "too weak"},
		{"mismatched", good, expiredKey, "do not match"},
		{"garbage", []byte("x"), []byte("y"), "do not match or are not PEM"},
	} {
		err := m.ApplyAndSave(store, settings.WebTLS{Mode: "upload", Redirect: true}, tc.cert, tc.key)
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Fatalf("%s should be rejected explaining %q: %v", tc.name, tc.wantErr, err)
		}
		if m.Current().Mode != "self" {
			t.Fatalf("%s mode must not change after failure: %s", tc.name, m.Current().Mode)
		}
		if _, err := os.Stat(filepath.Join(dir, "web-tls-upload.crt")); !os.IsNotExist(err) {
			t.Fatalf("%s must not write to disk after failure", tc.name)
		}
	}
	// No SAN: accepted but warned
	if err := m.ApplyAndSave(store, settings.WebTLS{Mode: "upload", Redirect: true}, noSAN, noSANKey); err != nil {
		t.Fatal(err)
	}
	if w := m.Status()["warnings"].([]string); len(w) == 0 || !strings.Contains(w[0], "SAN") {
		t.Fatalf("no SAN should warn: %v", w)
	}
	// With an uploaded certificate already present, sending no PEM reuses it; a bad certificate failing must not destroy the old files (rollback)
	before, _ := os.ReadFile(filepath.Join(dir, "web-tls-upload.crt"))
	if err := m.ApplyAndSave(store, settings.WebTLS{Mode: "upload", Redirect: false}, nil, nil); err != nil {
		t.Fatalf("reusing the saved certificate should succeed: %v", err)
	}
	if err := m.ApplyAndSave(store, settings.WebTLS{Mode: "upload"}, expired, expiredKey); err == nil {
		t.Fatal("bad certificate should be rejected")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "web-tls-upload.crt"))
	if string(before) != string(after) {
		t.Fatal("old certificate files should be kept intact after failure")
	}
	_ = good
	_ = goodKey
}

// TestWebTLSACMEValidation: ACME validation (no real Let's Encrypt connection): IP/localhost/bad email rejected, a good domain installs.
func TestWebTLSACMEValidation(t *testing.T) {
	dir := t.TempDir()
	store, _ := settings.Open(dir)
	m, err := NewWebTLSManager(dir, nil, false, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ domain, email, want string }{
		{"192.168.1.10", "a@example.com", "self-signed"},
		{"localhost", "a@example.com", "self-signed"},
		{"host.local", "a@example.com", "self-signed"},
		{"", "a@example.com", "domain"},
		{"nodot", "a@example.com", "malformed"},
		{"ok.example.com", "not-an-email", "email"},
		{"ok.example.com", "", "email"},
	} {
		err := m.ApplyAndSave(store, settings.WebTLS{Mode: "acme", Domain: tc.domain, Email: tc.email, Redirect: true}, nil, nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("acme %q/%q should be rejected mentioning %q: %v", tc.domain, tc.email, tc.want, err)
		}
	}
	if err := m.ApplyAndSave(store, settings.WebTLS{Mode: "acme", Domain: "Logbell.Example.COM", Email: "admin@example.com", Redirect: true}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if m.Current().Domain != "logbell.example.com" || !m.HSTS() {
		t.Fatalf("acme should normalise the domain and send HSTS: %+v", m.Current())
	}
	if fi, err := os.Stat(filepath.Join(dir, "acme-cache")); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
		t.Fatalf("ACME cache directory should be 0700: %v %v", fi, err)
	}
	// The plain ACME validation path is not swallowed by the redirect (with no pending token autocert answers 404, but not 308)
	addr, cleanup := startManagerServer(t, m)
	defer cleanup()
	code, hdr, _ := getBody(t, plainClient(), "http://"+addr+"/.well-known/acme-challenge/token123")
	if code == 308 || hdr.Get("Location") != "" {
		t.Fatalf("ACME validation path must not redirect: %d %q", code, hdr.Get("Location"))
	}
	code, hdr, _ = getBody(t, plainClient(), "http://"+addr+"/")
	if code != 308 || !strings.HasPrefix(hdr.Get("Location"), "https://") {
		t.Fatalf("acme plain HTTP should redirect: %d %q", code, hdr.Get("Location"))
	}
}

// TestWebTLSLockedAndDefaults: a locked manager refuses web changes; broken saved settings fall back to self-signed.
func TestWebTLSLockedAndDefaults(t *testing.T) {
	dir := t.TempDir()
	store, _ := settings.Open(dir)
	locked, err := NewLockedWebTLSManager(dir, "off", nil, nil, "-http")
	if err != nil {
		t.Fatal(err)
	}
	if err := locked.ApplyAndSave(store, settings.WebTLS{Mode: "self"}, nil, nil); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Fatalf("locked manager should refuse changes: %v", err)
	}
	if st := locked.Status(); st["locked"] != true || st["lock_reason"] != "-http" || st["mode"] != "off" {
		t.Fatalf("locked state should be reported honestly: %v", st)
	}
	// Saved upload but certificate files absent (backup restored onto a new machine): fall back to self with a warning, and still start
	m, err := NewWebTLSManager(dir, &settings.WebTLS{Mode: "upload", Redirect: true}, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if m.Current().Mode != "self" || len(m.Status()["warnings"].([]string)) == 0 {
		t.Fatalf("should fall back to self-signed with a warning: %+v %v", m.Current(), m.Status()["warnings"])
	}
}

// TestWebTLSAPI: admins can read/write, certificate download, audit log contains no private key.
func TestWebTLSAPI(t *testing.T) {
	e := newEnv(t)
	m, err := NewWebTLSManager(e.dir, nil, false, "")
	if err != nil {
		t.Fatal(err)
	}
	e.s.WebTLS = m
	adm := e.client()
	adm.login("admin", adminPass)
	code, body := adm.do("GET", "/api/v1/web-tls", "")
	if code != 200 || body["mode"] != "self" || body["locked"] != false {
		t.Fatalf("GET web-tls: %d %v", code, body)
	}
	certPEM, keyPEM := makeCert(t, 0, time.Now().Add(-time.Hour), time.Now().AddDate(1, 0, 0), []string{"localhost"})
	req, _ := json.Marshal(map[string]any{"mode": "upload", "redirect": true, "cert_pem": string(certPEM), "key_pem": string(keyPEM)})
	code, body = adm.do("PUT", "/api/v1/web-tls", string(req))
	if code != 200 || body["mode"] != "upload" {
		t.Fatalf("PUT upload: %d %v", code, body)
	}
	// The audit log must not contain private key material
	for _, rec := range e.aud.Recent(50) {
		if strings.Contains(rec.Detail, "PRIVATE KEY") {
			t.Fatalf("audit log leaks the private key: %s", rec.Detail)
		}
	}
	// Certificate download
	resp, err := adm.c.Get(e.srv.URL + "/api/v1/web-tls/cert")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), "BEGIN CERTIFICATE") {
		t.Fatalf("Certificate download: %d %q", resp.StatusCode, b)
	}
	// After switching to off, state and persistence agree
	code, body = adm.do("PUT", "/api/v1/web-tls", `{"mode":"off"}`)
	if code != 200 || body["mode"] != "off" || e.cfg.Get().WebTLS.Mode != "off" {
		t.Fatalf("PUT off: %d %v", code, body)
	}
	// Invalid mode gets 400
	if code, _ := adm.do("PUT", "/api/v1/web-tls", `{"mode":"bogus"}`); code != 400 {
		t.Fatalf("invalid mode should get 400: %d", code)
	}
}
