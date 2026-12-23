package web

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/settings"
)

// TestWebTLSHSTSMatrix: HSTS is sent only with a real certificate and redirect enabled; every other combination sends none.
func TestWebTLSHSTSMatrix(t *testing.T) {
	dir := t.TempDir()
	store, err := settings.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewWebTLSManager(dir, nil, false, "")
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := makeCert(t, 0, time.Now().Add(-time.Hour), time.Now().AddDate(1, 0, 0), []string{"localhost"})
	cases := []struct {
		name string
		cur  settings.WebTLS
		cert []byte
		key  []byte
		hsts bool
	}{
		{
			name: "self, no redirect",
			cur:  settings.WebTLS{Mode: "self"},
			hsts: false,
		},
		{
			name: "self, redirect but still none",
			cur:  settings.WebTLS{Mode: "self", Redirect: true},
			hsts: false,
		},
		{
			name: "off, none",
			cur:  settings.WebTLS{Mode: "off"},
			hsts: false,
		},
		{
			name: "upload, no redirect, none",
			cur:  settings.WebTLS{Mode: "upload"},
			cert: certPEM,
			key:  keyPEM,
			hsts: false,
		},
		{
			name: "upload, redirect, sent",
			cur:  settings.WebTLS{Mode: "upload", Redirect: true},
			hsts: true,
		},
		{
			name: "acme, no redirect, none",
			cur:  settings.WebTLS{Mode: "acme", Domain: "lb.example.com", Email: "a@example.com"},
			hsts: false,
		},
		{
			name: "acme, redirect, sent",
			cur:  settings.WebTLS{Mode: "acme", Domain: "lb.example.com", Email: "a@example.com", Redirect: true},
			hsts: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := m.ApplyAndSave(store, tc.cur, tc.cert, tc.key); err != nil {
				t.Fatal(err)
			}
			if got := m.HSTS(); got != tc.hsts {
				t.Fatalf("HSTS=%v, want %v", got, tc.hsts)
			}
			if got := m.HTTPS(); got != (tc.cur.Mode != "off") {
				t.Fatalf("HTTPS=%v does not match mode %s", got, tc.cur.Mode)
			}
		})
	}
}

// TestWebTLSPlainHandling: where plain requests go in HTTPS mode.
func TestWebTLSPlainHandling(t *testing.T) {
	dir := t.TempDir()
	store, err := settings.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewWebTLSManager(dir, nil, false, "")
	if err != nil {
		t.Fatal(err)
	}
	addr, cleanup := startManagerServer(t, m)
	defer cleanup()
	certPEM, keyPEM := makeCert(t, 0, time.Now().Add(-time.Hour), time.Now().AddDate(1, 0, 0), []string{"localhost"})

	// upload + redirect: path and query string preserved as-is
	if err := m.ApplyAndSave(store, settings.WebTLS{Mode: "upload", Redirect: true}, certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", "/login.html", "/api/v1/version", "/x?a=1&b=2", "/deep/nested/path"} {
		code, hdr, _ := getBody(t, plainClient(), "http://"+addr+path)
		if code != 308 {
			t.Fatalf("%s should get 308, got %d", path, code)
		}
		if want := "https://" + addr + path; hdr.Get("Location") != want {
			t.Fatalf("%s redirect target %q, want %q", path, hdr.Get("Location"), want)
		}
	}
	// upload without redirect: explanation page with the https address, no service
	if err := m.ApplyAndSave(store, settings.WebTLS{Mode: "upload"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	code, _, body := getBody(t, plainClient(), "http://"+addr+"/login.html")
	if code != 400 {
		t.Fatalf("plain HTTP without redirect should get 400, got %d", code)
	}
	if !strings.Contains(body, "https://"+addr+"/login.html") {
		t.Fatalf("explanation page should give the https address: %q", body)
	}
	if strings.Contains(body, "hello") {
		t.Fatal("explanation page must not contain normal service content")
	}
	// self + redirect: plain HTTP redirects too (when the user explicitly enabled it)
	if err := m.ApplyAndSave(store, settings.WebTLS{Mode: "self", Redirect: true}, nil, nil); err != nil {
		t.Fatal(err)
	}
	code, hdr, _ := getBody(t, plainClient(), "http://"+addr+"/")
	if code != 308 || hdr.Get("Location") != "https://"+addr+"/" {
		t.Fatalf("self+redirect should get 308: %d %q", code, hdr.Get("Location"))
	}
	// off: plain HTTP served normally; TLS handshake refused
	if err := m.ApplyAndSave(store, settings.WebTLS{Mode: "off"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	code, _, body = getBody(t, plainClient(), "http://"+addr+"/")
	if code != 200 || body != "hello" {
		t.Fatalf("off plain HTTP should work: %d %q", code, body)
	}
	if _, err := httpsClient().Get("https://" + addr + "/"); err == nil {
		t.Fatal("TLS should fail when off")
	}
	// Switch back to self: HTTPS recovers at once
	if err := m.ApplyAndSave(store, settings.WebTLS{Mode: "self"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	code, _, body = getBody(t, httpsClient(), "https://"+addr+"/")
	if code != 200 || body != "hello" {
		t.Fatalf("HTTPS should work after switching back to self: %d %q", code, body)
	}
}

// TestWebTLSCertVariants: the upload acceptance surface: RSA 2048, ECDSA, IP SAN, near-expiry warning.
func TestWebTLSCertVariants(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name       string
		rsaBits    int
		notBefore  time.Time
		notAfter   time.Time
		dns        []string
		wantWarn   string
		wantReject string
	}{
		{
			name:      "RSA 2048 ok",
			rsaBits:   2048,
			notBefore: now.Add(-time.Hour),
			notAfter:  now.AddDate(1, 0, 0),
			dns:       []string{"lb.example.com"},
		},
		{
			name:      "ECDSA P-256 ok",
			notBefore: now.Add(-time.Hour),
			notAfter:  now.AddDate(1, 0, 0),
			dns:       []string{"localhost"},
		},
		{
			name:      "wildcard SAN",
			notBefore: now.Add(-time.Hour),
			notAfter:  now.AddDate(1, 0, 0),
			dns:       []string{"*.example.com"},
		},
		{
			name:      "multiple SANs",
			notBefore: now.Add(-time.Hour),
			notAfter:  now.AddDate(1, 0, 0),
			dns:       []string{"a.example.com", "b.example.com", "localhost"},
		},
		{
			name:      "expires in under 30 days, warn only",
			notBefore: now.Add(-time.Hour),
			notAfter:  now.AddDate(0, 0, 10),
			dns:       []string{"localhost"},
			wantWarn:  "less than 30 days",
		},
		{
			name:      "no SAN, warn only",
			notBefore: now.Add(-time.Hour),
			notAfter:  now.AddDate(1, 0, 0),
			wantWarn:  "SAN",
		},
		{
			name:       "RSA 1024 rejected",
			rsaBits:    1024,
			notBefore:  now.Add(-time.Hour),
			notAfter:   now.AddDate(1, 0, 0),
			dns:        []string{"localhost"},
			wantReject: "too weak",
		},
		{
			name:       "just expired, rejected",
			notBefore:  now.AddDate(-1, 0, 0),
			notAfter:   now.Add(-time.Minute),
			dns:        []string{"localhost"},
			wantReject: "expired",
		},
		{
			name:       "valid from tomorrow, rejected",
			notBefore:  now.AddDate(0, 0, 1),
			notAfter:   now.AddDate(1, 0, 0),
			dns:        []string{"localhost"},
			wantReject: "not yet valid",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			certPEM, keyPEM := makeCert(t, tc.rsaBits, tc.notBefore, tc.notAfter, tc.dns)
			cert, warnings, err := validateUploadedCert(certPEM, keyPEM, now)
			if tc.wantReject != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantReject) {
					t.Fatalf("should be rejected mentioning %q: %v", tc.wantReject, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cert == nil || cert.Leaf == nil {
				t.Fatal("should return a certificate with Leaf set")
			}
			if tc.wantWarn != "" {
				found := false
				for _, w := range warnings {
					if strings.Contains(w, tc.wantWarn) {
						found = true
					}
				}
				if !found {
					t.Fatalf("should warn mentioning %q: %v", tc.wantWarn, warnings)
				}
			}
		})
	}
	// A certificate chain (multiple PEMs) is accepted; Leaf is the first
	leaf, leafKey := makeCert(t, 0, now.Add(-time.Hour), now.AddDate(1, 0, 0), []string{"localhost"})
	chain, _ := makeCert(t, 0, now.Add(-time.Hour), now.AddDate(2, 0, 0), []string{"ca.example.com"})
	cert, _, err := validateUploadedCert(append(leaf, chain...), leafKey, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.Certificate) != 2 {
		t.Fatalf("chain should keep 2 certificates, got %d", len(cert.Certificate))
	}
	// Swapped private key and certificate should be rejected
	if _, _, err := validateUploadedCert(leafKey, leaf, now); err == nil {
		t.Fatal("swapped certificate/key should be rejected")
	}
	// Empty input should be rejected
	if _, _, err := validateUploadedCert(nil, nil, now); err == nil {
		t.Fatal("empty input should be rejected")
	}
	if _, _, err := validateUploadedCert(leaf, nil, now); err == nil {
		t.Fatal("missing private key should be rejected")
	}
	if _, _, err := validateUploadedCert(nil, leafKey, now); err == nil {
		t.Fatal("missing certificate should be rejected")
	}
}

// TestWebTLSStatusAndDownload: status reporting and certificate download in each mode.
func TestWebTLSStatusAndDownload(t *testing.T) {
	dir := t.TempDir()
	store, err := settings.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewWebTLSManager(dir, nil, false, "")
	if err != nil {
		t.Fatal(err)
	}
	// self: certificate summary present, downloadable
	st := m.Status()
	cert, ok := st["cert"].(*CertInfo)
	if !ok || cert == nil {
		t.Fatalf("self should have a certificate summary: %v", st)
	}
	if !cert.SelfSigned {
		t.Fatal("self-signed certificate should be marked self_signed")
	}
	if len(cert.Fingerprint) != 95 { // 32 bytes * 2 + 31 colons
		t.Fatalf("fingerprint format wrong: %q", cert.Fingerprint)
	}
	if !strings.Contains(string(m.CertPEM()), "BEGIN CERTIFICATE") {
		t.Fatal("self should allow downloading the certificate PEM")
	}
	// off: no certificate summary, nothing to download
	if err := m.ApplyAndSave(store, settings.WebTLS{Mode: "off"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, has := m.Status()["cert"]; has {
		t.Fatal("off must not have a certificate summary")
	}
	if len(m.CertPEM()) != 0 {
		t.Fatal("off must not have a downloadable certificate")
	}
	// acme not yet issued: no certificate summary, nothing to download, but the mode is reported honestly
	if err := m.ApplyAndSave(store, settings.WebTLS{Mode: "acme", Domain: "lb.example.com", Email: "a@example.com", Redirect: true}, nil, nil); err != nil {
		t.Fatal(err)
	}
	st = m.Status()
	if st["mode"] != "acme" || st["domain"] != "lb.example.com" || st["email"] != "a@example.com" {
		t.Fatalf("acme status wrong: %v", st)
	}
	if _, has := st["cert"]; has {
		t.Fatal("unissued acme must not have a certificate summary")
	}
	if len(m.CertPEM()) != 0 {
		t.Fatal("unissued acme must not have a downloadable certificate")
	}
	// upload: summary includes SANs
	certPEM, keyPEM := makeCert(t, 0, time.Now().Add(-time.Hour), time.Now().AddDate(1, 0, 0), []string{"lb.example.com"})
	if err := m.ApplyAndSave(store, settings.WebTLS{Mode: "upload", Redirect: true}, certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	cert = m.Status()["cert"].(*CertInfo)
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "lb.example.com" {
		t.Fatalf("upload summary SANs wrong: %+v", cert)
	}
	if string(m.CertPEM()) != string(certPEM) {
		t.Fatal("download should be the uploaded certificate verbatim")
	}
}

// TestWebTLSLockedUpload: startup -cert/-key locks upload: validation still applies, the web UI cannot change it.
func TestWebTLSLockedUpload(t *testing.T) {
	dir := t.TempDir()
	store, err := settings.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := makeCert(t, 0, time.Now().Add(-time.Hour), time.Now().AddDate(1, 0, 0), []string{"localhost"})
	m, err := NewLockedWebTLSManager(dir, "upload", certPEM, keyPEM, "-cert/-key")
	if err != nil {
		t.Fatal(err)
	}
	if !m.Locked || m.Current().Mode != "upload" || !m.HSTS() {
		t.Fatalf("locked upload status wrong: locked=%v cur=%+v hsts=%v", m.Locked, m.Current(), m.HSTS())
	}
	if err := m.ApplyAndSave(store, settings.WebTLS{Mode: "off"}, nil, nil); err == nil {
		t.Fatal("web change should be refused when locked")
	}
	if m.Current().Mode != "upload" {
		t.Fatal("mode must not change after refusal")
	}
	// A bad certificate in the locked case must error at startup, not at runtime
	expired, expiredKey := makeCert(t, 0, time.Now().AddDate(-2, 0, 0), time.Now().Add(-time.Hour), []string{"localhost"})
	if _, err := NewLockedWebTLSManager(dir, "upload", expired, expiredKey, "-cert/-key"); err == nil {
		t.Fatal("locked startup with an expired certificate should error")
	}
	if _, err := NewLockedWebTLSManager(dir, "upload", []byte("x"), []byte("y"), "-cert/-key"); err == nil {
		t.Fatal("locked startup with a garbage certificate should error")
	}
	// Locked self / off
	self, err := NewLockedWebTLSManager(dir, "self", nil, nil, "-tls auto")
	if err != nil || self.Current().Mode != "self" || self.HSTS() {
		t.Fatalf("locked self: %v %+v", err, self.Current())
	}
	off, err := NewLockedWebTLSManager(dir, "off", nil, nil, "-http")
	if err != nil || off.HTTPS() {
		t.Fatalf("locked off: %v %+v", err, off.Current())
	}
}

// TestWebTLSApplyRollback: when saving fails, files and mode both revert.
func TestWebTLSApplyRollback(t *testing.T) {
	dir := t.TempDir()
	store, err := settings.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewWebTLSManager(dir, nil, false, "")
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := makeCert(t, 0, time.Now().Add(-time.Hour), time.Now().AddDate(1, 0, 0), []string{"localhost"})
	if err := m.ApplyAndSave(store, settings.WebTLS{Mode: "upload", Redirect: true}, certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	// Make settings.json unwritable: replace the settings.json in the directory with a directory
	settingsPath := filepath.Join(dir, "settings.json")
	if err := os.Remove(settingsPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(settingsPath, 0o700); err != nil {
		t.Fatal(err)
	}
	newCert, newKey := makeCert(t, 0, time.Now().Add(-time.Hour), time.Now().AddDate(2, 0, 0), []string{"other.example.com"})
	err = m.ApplyAndSave(store, settings.WebTLS{Mode: "upload", Redirect: true}, newCert, newKey)
	if err == nil {
		t.Fatal("save failure should error")
	}
	if m.Current().Mode != "upload" {
		t.Fatalf("mode should stay upload after failure: %s", m.Current().Mode)
	}
	got, err := os.ReadFile(filepath.Join(dir, "web-tls-upload.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(certPEM) {
		t.Fatal("uploaded certificate file should roll back to the old certificate after save failure")
	}
	gotKey, err := os.ReadFile(filepath.Join(dir, "web-tls-upload.key"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotKey) != string(keyPEM) {
		t.Fatal("private key file should roll back to the old key after save failure")
	}
	os.Remove(settingsPath)
}

// TestWebTLSAPIEdge: API edges: locked refusal, acme certificate download 404, invalid JSON.
func TestWebTLSAPIEdge(t *testing.T) {
	e := newEnv(t)
	locked, err := NewLockedWebTLSManager(e.dir, "off", nil, nil, "-http")
	if err != nil {
		t.Fatal(err)
	}
	e.s.WebTLS = locked
	adm := e.client()
	adm.login("admin", adminPass)
	code, body := adm.do("GET", "/api/v1/web-tls", "")
	if code != 200 || body["locked"] != true || body["lock_reason"] != "-http" {
		t.Fatalf("locked status: %d %v", code, body)
	}
	code, body = adm.do("PUT", "/api/v1/web-tls", `{"mode":"self"}`)
	if code != 400 {
		t.Fatalf("PUT when locked should get 400: %d %v", code, body)
	}
	// Swap in an unlocked acme manager: download before issuance gets 404
	m, err := NewWebTLSManager(e.dir, &settings.WebTLS{Mode: "acme", Domain: "lb.example.com", Email: "a@example.com", Redirect: true}, false, "")
	if err != nil {
		t.Fatal(err)
	}
	e.s.WebTLS = m
	resp, err := adm.c.Get(e.srv.URL + "/api/v1/web-tls/cert")
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("unissued acme download should get 404: %d", resp.StatusCode)
	}
	// Invalid JSON gets 400 with a stable error code
	code, body = adm.do("PUT", "/api/v1/web-tls", `{not json`)
	if code != 400 || errCode(body) != ErrInvalidJSON {
		t.Fatalf("invalid JSON: %d %v", code, body)
	}
	// A bad acme domain is rejected via the API with a suggestion
	code, body = adm.do("PUT", "/api/v1/web-tls", `{"mode":"acme","domain":"127.0.0.1","email":"a@example.com"}`)
	if code != 400 {
		t.Fatalf("acme IP domain should get 400: %d %v", code, body)
	}
	msg, _ := body["error"].(map[string]any)["message"].(string)
	if !strings.Contains(msg, "self-signed") {
		t.Fatalf("rejection should suggest self-signed: %q", msg)
	}
}

// TestWebTLSCookieSecure: cookie Secure follows hot mode switches.
func TestWebTLSCookieSecure(t *testing.T) {
	e := newEnv(t)
	m, err := NewWebTLSManager(e.dir, nil, false, "")
	if err != nil {
		t.Fatal(err)
	}
	e.s.WebTLS = m
	login := func() string {
		req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/login", strings.NewReader(`{"user":"admin","password":"`+adminPass+`"}`))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		io.ReadAll(resp.Body)
		for _, c := range resp.Cookies() {
			if c.Name == cookieName {
				if c.Secure {
					return "secure"
				}
				return "plain"
			}
		}
		return "none"
	}
	if got := login(); got != "secure" {
		t.Fatalf("cookie should be Secure in self mode: %s", got)
	}
	if err := m.ApplyAndSave(e.cfg, settings.WebTLS{Mode: "off"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := login(); got != "plain" {
		t.Fatalf("cookie must not be Secure in off mode (or browsers will not send it back): %s", got)
	}
	if err := m.ApplyAndSave(e.cfg, settings.WebTLS{Mode: "self"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := login(); got != "secure" {
		t.Fatalf("cookie should be Secure again after switching back to self: %s", got)
	}
}

// TestWebTLSSniffGarbage: the sniffing layer does not hang on garbage connections: connect-and-drop, half a request.
func TestWebTLSSniffGarbage(t *testing.T) {
	dir := t.TempDir()
	m, err := NewWebTLSManager(dir, nil, false, "")
	if err != nil {
		t.Fatal(err)
	}
	addr, cleanup := startManagerServer(t, m)
	defer cleanup()
	// Connect and drop immediately
	for i := 0; i < 5; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	// Send one byte and drop
	for i := 0; i < 5; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte{0x16})
		c.Close()
	}
	// Send half a plain request and drop
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("GET / HTTP/1.1\r\n"))
	c.Close()
	// Service still works
	code, _, body := getBody(t, httpsClient(), "https://"+addr+"/")
	if code != 200 || body != "hello" {
		t.Fatalf("service should work after garbage connections: %d %q", code, body)
	}
	// TLS version floor: TLS 1.1 refused, TLS 1.2 works
	for _, tc := range []struct {
		name    string
		version uint16
		wantErr bool
	}{
		{"TLS1.0", tls.VersionTLS10, true},
		{"TLS1.1", tls.VersionTLS11, true},
		{"TLS1.2", tls.VersionTLS12, false},
		{"TLS1.3", tls.VersionTLS13, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cl := &http.Client{Transport: &http.Transport{DisableKeepAlives: true,
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tc.version, MaxVersion: tc.version}}, //nolint:gosec // test
				Timeout: 5 * time.Second}
			resp, err := cl.Get("https://" + addr + "/")
			if tc.wantErr && err == nil {
				resp.Body.Close()
				t.Fatalf("%s should be refused", tc.name)
			}
			if !tc.wantErr {
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != 200 {
					t.Fatalf("%s should work: %d", tc.name, resp.StatusCode)
				}
			}
		})
	}
}

// TestWebTLSRestoreApply: a backup restore carrying web_tls applies it; with the certificate missing, keep the current state and warn.
func TestWebTLSRestoreApply(t *testing.T) {
	e := newEnv(t)
	m, err := NewWebTLSManager(e.dir, nil, false, "")
	if err != nil {
		t.Fatal(err)
	}
	e.s.WebTLS = m
	adm := e.client()
	adm.login("admin", adminPass)
	// Back up the current settings first
	resp, err := adm.c.Get(e.srv.URL + "/api/v1/backup")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var backup map[string]any
	if err := json.Unmarshal(raw, &backup); err != nil {
		t.Fatal(err)
	}
	// Put upload in the backup (no uploaded certificate files on this machine): restore succeeds but stays self with a warning
	backup["settings"].(map[string]any)["web_tls"] = map[string]any{"mode": "upload", "redirect": true}
	body, _ := json.Marshal(backup)
	code, _ := adm.do("POST", "/api/v1/restore", string(body))
	if code != 200 {
		t.Fatalf("restore should succeed: %d", code)
	}
	if m.Current().Mode != "self" {
		t.Fatalf("missing certificate should stay self: %s", m.Current().Mode)
	}
	if len(m.Status()["warnings"].([]string)) == 0 {
		t.Fatal("there should be a warning that the backup HTTPS settings were not enabled")
	}
	adm.login("admin", adminPass) // restoring accounts invalidates the session; log in again
	// Put off in the backup: it takes effect immediately after restore
	backup["settings"].(map[string]any)["web_tls"] = map[string]any{"mode": "off"}
	body, _ = json.Marshal(backup)
	code, _ = adm.do("POST", "/api/v1/restore", string(body))
	if code != 200 {
		t.Fatalf("restoring off should succeed: %d", code)
	}
	if m.Current().Mode != "off" {
		t.Fatalf("should be off immediately after restore: %s", m.Current().Mode)
	}
}
