package web

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/githubflyideas/logbell/internal/settings"
)

// WebTLSManager manages the web console HTTPS mode, with hot switching on the same port:
// one listener tells TLS (0x16) from plain HTTP by the first byte, a mode switch affects only new connections,
// and established connections are unaffected. Modes: off = HTTP only / self = self-signed / upload = uploaded certificate /
// acme = Let's Encrypt automatic certificate. When a startup flag sets it explicitly the manager is Locked: the web UI can view but not change it.
type WebTLSManager struct {
	dir        string // data directory: self-signed/uploaded certificates and the ACME cache all live here
	Locked     bool
	LockReason string

	mu       sync.RWMutex
	cur      settings.WebTLS
	cert     *tls.Certificate // current self/upload certificate
	certPEM  []byte           // current certificate PEM (for download; empty for acme, read from cache after issuance)
	acme     *autocert.Manager
	warnings []string
}

// NewWebTLSManager builds a manager from the initial settings. A nil initial means it was never set in the web UI:
// keep the command-line behaviour -- self-signed by default (as in old versions, no sudden switch).
func NewWebTLSManager(dir string, initial *settings.WebTLS, locked bool, lockReason string) (*WebTLSManager, error) {
	m := &WebTLSManager{dir: dir, Locked: locked, LockReason: lockReason}
	cur := settings.WebTLS{Mode: "self"}
	if initial != nil {
		cur = *initial
	}
	if err := m.apply(cur, nil, nil); err != nil {
		// The saved settings cannot be used on this machine (e.g. a backup restored upload but the certificate files are absent):
		// fall back to self-signed and say so plainly; never let the console fail to start.
		log.Printf("Warning: the saved web HTTPS setting (%s) cannot be enabled: %v. A self-signed certificate is used for now; configure it again on the System page", cur.Mode, err)
		if err := m.apply(settings.WebTLS{Mode: "self"}, nil, nil); err != nil {
			return nil, err
		}
		m.warnings = append(m.warnings, "the saved HTTPS setting cannot be enabled; a self-signed certificate is used for now: "+err.Error())
	}
	return m, nil
}

// NewLockedWebTLSManager is for the startup-flag-locked case: certPEM/keyPEM hold the -cert/-key contents (upload),
// empty when mode=off.
func NewLockedWebTLSManager(dir, mode string, certPEM, keyPEM []byte, reason string) (*WebTLSManager, error) {
	m := &WebTLSManager{dir: dir, Locked: true, LockReason: reason}
	cur := settings.WebTLS{Mode: mode, Redirect: mode == "upload"}
	if err := m.apply(cur, certPEM, keyPEM); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *WebTLSManager) uploadPaths() (string, string) {
	return filepath.Join(m.dir, "web-tls-upload.crt"), filepath.Join(m.dir, "web-tls-upload.key")
}

// apply installs a mode on the manager (without writing settings.json). Non-empty certPEM/keyPEM are a newly uploaded certificate.
func (m *WebTLSManager) apply(cur settings.WebTLS, certPEM, keyPEM []byte) error {
	cur, err := settings.NormalizeWebTLS(cur)
	if err != nil {
		return err
	}
	var cert *tls.Certificate
	var pemBytes []byte
	var acmeMgr *autocert.Manager
	var warnings []string
	switch cur.Mode {
	case "off":
	case "self":
		cf, kf, err := SelfSigned(m.dir)
		if err != nil {
			return fmt.Errorf("cannot generate a self-signed certificate: %w", err)
		}
		c, err := tls.LoadX509KeyPair(cf, kf)
		if err != nil {
			return fmt.Errorf("cannot read the self-signed certificate: %w", err)
		}
		cert = &c
		if pemBytes, err = os.ReadFile(cf); err != nil {
			return fmt.Errorf("cannot read the self-signed certificate: %w", err)
		}
	case "upload":
		if len(certPEM) == 0 { // no new certificate sent: use the saved uploaded certificate
			cf, kf := m.uploadPaths()
			var err error
			if certPEM, err = os.ReadFile(cf); err != nil {
				return fmt.Errorf("no certificate has been uploaded yet; upload a certificate and private key (PEM) first")
			}
			if keyPEM, err = os.ReadFile(kf); err != nil {
				return fmt.Errorf("the saved uploaded private key cannot be read; upload the certificate and private key again")
			}
		}
		c, w, err := validateUploadedCert(certPEM, keyPEM, time.Now())
		if err != nil {
			return err
		}
		cert, warnings, pemBytes = c, w, certPEM
	case "acme":
		cache := filepath.Join(m.dir, "acme-cache")
		if err := os.MkdirAll(cache, 0o700); err != nil {
			return fmt.Errorf("cannot create the ACME cache directory: %w", err)
		}
		if err := os.Chmod(cache, 0o700); err != nil { // MkdirAll leaves an existing directory's mode alone
			return fmt.Errorf("cannot set permissions on the ACME cache directory: %w", err)
		}
		acmeMgr = &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			Cache:      autocert.DirCache(cache),
			HostPolicy: autocert.HostWhitelist(cur.Domain),
			Email:      cur.Email,
		}
	}
	m.mu.Lock()
	m.cur, m.cert, m.certPEM, m.acme, m.warnings = cur, cert, pemBytes, acmeMgr, warnings
	m.mu.Unlock()
	return nil
}

// Current returns the settings currently in effect.
func (m *WebTLSManager) Current() settings.WebTLS {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cur
}

// HTTPS reports whether HTTPS is currently in use (decides cookie Secure).
func (m *WebTLSManager) HTTPS() bool { return m.Current().Mode != "off" }

// HSTS is sent only with a real certificate (upload/acme) and redirect enabled: HSTS with a self-signed certificate would lock users
// onto an untrusted certificate, and browsers would still refuse plain HTTP after HTTPS is turned off.
func (m *WebTLSManager) HSTS() bool {
	c := m.Current()
	return (c.Mode == "upload" || c.Mode == "acme") && c.Redirect
}

// validateUploadedCert validates an uploaded certificate + private key: pairing, validity period, weak keys rejected;
// a missing SAN and the like only warn. Returns a ready-to-use certificate and the warnings.
func validateUploadedCert(certPEM, keyPEM []byte, now time.Time) (*tls.Certificate, []string, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("the certificate and private key do not match or are not PEM (certificate -----BEGIN CERTIFICATE-----, private key -----BEGIN ... PRIVATE KEY-----): %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, nil, fmt.Errorf("cannot parse the certificate: %w", err)
	}
	cert.Leaf = leaf
	if now.Before(leaf.NotBefore) {
		return nil, nil, fmt.Errorf("the certificate is not yet valid (from %s); check the server clock or use another certificate", leaf.NotBefore.Format("2006-01-02 15:04"))
	}
	if now.After(leaf.NotAfter) {
		return nil, nil, fmt.Errorf("the certificate has expired (at %s); use one that is still valid", leaf.NotAfter.Format("2006-01-02 15:04"))
	}
	switch pub := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			return nil, nil, fmt.Errorf("the RSA key has only %d bits, which is too weak (at least 2048); reissue the certificate", pub.N.BitLen())
		}
	case *ecdsa.PublicKey:
		if pub.Curve.Params().BitSize < 256 {
			return nil, nil, fmt.Errorf("the elliptic curve key is too weak (at least P-256); reissue the certificate")
		}
	default:
		return nil, nil, fmt.Errorf("unsupported certificate public key type %T; use an RSA 2048+ or ECDSA P-256+ certificate", leaf.PublicKey)
	}
	var warnings []string
	if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		warnings = append(warnings, "the certificate has no SAN (domain or IP list) and modern browsers will reject it; reissue it with a SAN")
	}
	if leaf.NotAfter.Sub(now) < 30*24*time.Hour {
		warnings = append(warnings, fmt.Sprintf("the certificate expires on %s (in less than 30 days); renew it in advance", leaf.NotAfter.Format("2006-01-02")))
	}
	return &cert, warnings, nil
}

// getCertificate is the certificate source during the TLS handshake: acme delegates to autocert (automatic issuance/renewal),
// other modes return the current certificate. New handshakes use the new certificate immediately after a mode switch.
func (m *WebTLSManager) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	mode, cert, acmeMgr := m.cur.Mode, m.cert, m.acme
	m.mu.RUnlock()
	if mode == "acme" && acmeMgr != nil {
		return acmeMgr.GetCertificate(hello)
	}
	if cert == nil {
		return nil, fmt.Errorf("no certificate is available for the current mode %s", mode)
	}
	return cert, nil
}

func (m *WebTLSManager) tlsConfig() *tls.Config {
	cfg := TLSConfig()
	cfg.GetCertificate = m.getCertificate
	cfg.NextProtos = []string{"h2", "http/1.1", acme.ALPNProto} // acme-tls/1 for Let's Encrypt TLS-ALPN validation
	return cfg
}

// Listener wraps the underlying listener, providing same-port HTTP/HTTPS coexistence and hot switching.
func (m *WebTLSManager) Listener(inner net.Listener) net.Listener {
	return &sniffListener{Listener: inner, m: m}
}

type sniffListener struct {
	net.Listener
	m *WebTLSManager
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// Accept reads the first byte and routes. Connections answered directly (redirect / explanation page / ACME HTTP validation)
// are handled and closed here, then it waits for the next; the rest go to http.Server.
func (l *sniffListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		c, handled := l.m.sniff(conn)
		if handled {
			continue
		}
		return c, nil
	}
}

func (m *WebTLSManager) sniff(conn net.Conn) (net.Conn, bool) {
	if err := conn.SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
		_ = conn.Close() // a connection without a deadline could hold a slot forever
		return nil, true
	}
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		_ = conn.Close() // the request was answered or never arrived; nothing is pending
		return nil, true
	}
	cur := m.Current()
	isTLS := first[0] == 0x16 // first byte of a TLS ClientHello
	switch {
	case cur.Mode == "off" && isTLS:
		// Plain mode receiving an HTTPS request: answer with a plain-text explanation (browsers show a connection error,
		// but curl/logs show the reason) instead of silently hanging up.
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second)) // best effort: the connection is closed right after
		_, _ = io.WriteString(conn,                                // best-effort explanation before hanging up "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n"+
			"Logbell currently serves HTTP only (HTTPS is disabled). Use an http:// address, or re-enable HTTPS on the System page.\r\n")
		_ = conn.Close() // the request was answered or never arrived; nothing is pending
		return nil, true
	case cur.Mode == "off":
		if err := conn.SetReadDeadline(time.Time{}); err != nil {
			_ = conn.Close() // the connection is already broken
			return nil, true
		}
		return &bufferedConn{Conn: conn, r: br}, false
	case isTLS:
		if err := conn.SetReadDeadline(time.Time{}); err != nil {
			_ = conn.Close() // the connection is already broken
			return nil, true
		}
		return tls.Server(&bufferedConn{Conn: conn, r: br}, m.tlsConfig()), false
	default:
		// HTTPS mode receiving plain HTTP: ACME validation first, then redirect or an explanation page per settings.
		m.servePlain(conn, br, cur)
		_ = conn.Close() // the request was answered or never arrived; nothing is pending
		return nil, true
	}
}

// servePlain handles plain requests in HTTPS mode: read the request line and Host,
// hand ACME HTTP-01 validation to autocert; with redirect enabled, 308 to https:// same host and path;
// otherwise answer with an explanation page giving the https address.
func (m *WebTLSManager) servePlain(conn net.Conn, br *bufio.Reader, cur settings.WebTLS) {
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return
	}
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	host := req.Host
	if host == "" {
		host = conn.LocalAddr().String()
	}
	path := req.URL.RequestURI()
	if cur.Mode == "acme" && strings.HasPrefix(req.URL.Path, "/.well-known/acme-challenge/") {
		m.mu.RLock()
		mgr := m.acme
		m.mu.RUnlock()
		if mgr != nil {
			rw := &connResponseWriter{conn: conn, header: http.Header{}}
			mgr.HTTPHandler(nil).ServeHTTP(rw, req)
			rw.finish()
			return
		}
	}
	httpsURL := "https://" + host + path
	if cur.Redirect {
		fmt.Fprintf(conn, "HTTP/1.1 308 Permanent Redirect\r\nLocation: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", httpsURL)
		return
	}
	body := fmt.Sprintf("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>HTTPS required</title>"+
		"<body style=\"font-family:sans-serif;margin:3em\"><h1>Use HTTPS to access Logbell</h1>"+
		"<p>HTTPS is enabled for the console; plain HTTP is not served.</p><p><a href=\"%s\">%s</a></p></body></html>", httpsURL, httpsURL)
	fmt.Fprintf(conn, "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}

// connResponseWriter writes the autocert HTTP validation response back to the raw connection.
type connResponseWriter struct {
	conn   net.Conn
	header http.Header
	code   int
	body   bytes.Buffer
}

func (w *connResponseWriter) Header() http.Header         { return w.header }
func (w *connResponseWriter) WriteHeader(code int)        { w.code = code }
func (w *connResponseWriter) Write(b []byte) (int, error) { return w.body.Write(b) }
func (w *connResponseWriter) finish() {
	if w.code == 0 {
		w.code = 200
	}
	fmt.Fprintf(w.conn, "HTTP/1.1 %d %s\r\n", w.code, http.StatusText(w.code))
	_ = w.header.Write(w.conn) // best effort on a one-shot connection; fmt writes around it are unchecked too
	fmt.Fprintf(w.conn, "Content-Length: %d\r\nConnection: close\r\n\r\n", w.body.Len())
	_, _ = w.conn.Write(w.body.Bytes()) // best effort on a one-shot connection that closes next
}

// CertInfo summarises the current certificate (for display on the page).
type CertInfo struct {
	Subject     string   `json:"subject"`
	Issuer      string   `json:"issuer"`
	DNSNames    []string `json:"dns_names,omitempty"`
	IPAddresses []string `json:"ip_addresses,omitempty"`
	NotAfter    string   `json:"not_after"`
	Fingerprint string   `json:"fingerprint"` // SHA-256, colon-separated
	SelfSigned  bool     `json:"self_signed"`
}

func certInfo(leaf *x509.Certificate) *CertInfo {
	sum := sha256.Sum256(leaf.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = strings.ToUpper(hex.EncodeToString([]byte{b}))
	}
	ips := make([]string, len(leaf.IPAddresses))
	for i, ip := range leaf.IPAddresses {
		ips[i] = ip.String()
	}
	return &CertInfo{
		Subject: leaf.Subject.String(), Issuer: leaf.Issuer.String(),
		DNSNames: leaf.DNSNames, IPAddresses: ips,
		NotAfter:    leaf.NotAfter.Format(time.RFC3339),
		Fingerprint: strings.Join(parts, ":"),
		SelfSigned:  bytes.Equal(leaf.RawSubject, leaf.RawIssuer),
	}
}

// Status returns the full state for API display.
func (m *WebTLSManager) Status() map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := map[string]any{
		"mode": m.cur.Mode, "domain": m.cur.Domain, "email": m.cur.Email,
		"redirect": m.cur.Redirect, "locked": m.Locked, "lock_reason": m.LockReason,
		"warnings": m.warnings,
	}
	if m.cert != nil && m.cert.Leaf != nil {
		out["cert"] = certInfo(m.cert.Leaf)
	} else if m.cur.Mode == "acme" {
		if leaf := m.acmeCachedLeaf(); leaf != nil {
			out["cert"] = certInfo(leaf)
		}
	}
	return out
}

// acmeCachedLeaf reads the issued certificate from the autocert cache (nil if none was ever issued).
func (m *WebTLSManager) acmeCachedLeaf() *x509.Certificate {
	if m.acme == nil {
		return nil
	}
	data, err := m.acme.Cache.Get(context.Background(), m.cur.Domain)
	if err != nil {
		return nil
	}
	// autocert cache format: private key PEM and certificate chain PEM concatenated
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil
		}
		if block.Type == "CERTIFICATE" {
			leaf, err := x509.ParseCertificate(block.Bytes)
			if err == nil {
				return leaf
			}
			return nil
		}
	}
}

// CertPEM returns the current certificate PEM (to download and import as trusted). Nil when acme has not issued yet.
func (m *WebTLSManager) CertPEM() []byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.certPEM) > 0 {
		return m.certPEM
	}
	if leaf := m.acmeCachedLeaf(); leaf != nil {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	}
	return nil
}

// writeAtomic writes a temp file then renames it, with permissions set in one go.
func writeAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil { // WriteFile leaves an existing file's mode alone
		return errors.Join(err, os.Remove(tmp))
	}
	if err := os.Rename(tmp, path); err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	return nil
}

// ApplyAndSave is the full web-save path: validate -> write the uploaded certificate to disk (rolling back old files on failure) ->
// write settings.json -> hot switch. If any step fails, the mode in effect is unchanged.
func (m *WebTLSManager) ApplyAndSave(store *settings.Store, cur settings.WebTLS, certPEM, keyPEM []byte) error {
	if m.Locked {
		return fmt.Errorf("the HTTPS mode is locked by a start option (%s) and cannot be changed here; remove the option and restart to configure it in the console", m.LockReason)
	}
	cur, err := settings.NormalizeWebTLS(cur)
	if err != nil {
		return err
	}
	// Validate fully first (including the certificate); touch no files until it is known to install
	probe := &WebTLSManager{dir: m.dir}
	if err := probe.apply(cur, certPEM, keyPEM); err != nil {
		return err
	}
	// Write the uploaded certificate to disk: back up the old files first, restore them if writing or saving fails
	var restore func() error
	if cur.Mode == "upload" && len(certPEM) > 0 {
		cf, kf := m.uploadPaths()
		oldCert, certErr := os.ReadFile(cf)
		oldKey, keyErr := os.ReadFile(kf)
		restore = func() error {
			var errs []error
			if certErr == nil {
				errs = append(errs, writeAtomic(cf, oldCert, 0o644))
			} else if err := os.Remove(cf); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
			if keyErr == nil {
				errs = append(errs, writeAtomic(kf, oldKey, 0o600))
			} else if err := os.Remove(kf); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
			if err := errors.Join(errs...); err != nil {
				return fmt.Errorf("cannot restore the previous certificate files: %w", err)
			}
			return nil
		}
		if err := writeAtomic(cf, certPEM, 0o644); err != nil {
			return errors.Join(fmt.Errorf("cannot save the uploaded certificate: %w", err), restore())
		}
		if err := writeAtomic(kf, keyPEM, 0o600); err != nil {
			return errors.Join(fmt.Errorf("cannot save the uploaded private key: %w", err), restore())
		}
	}
	old := m.Current()
	if err := store.SetWebTLS(cur); err != nil {
		err = fmt.Errorf("cannot save the HTTPS setting: %w", err)
		if restore != nil {
			err = errors.Join(err, restore())
		}
		return err
	}
	if err := m.apply(cur, certPEM, keyPEM); err != nil {
		// In theory probe already verified this; if it really fails, roll back both settings and files
		if rerr := store.SetWebTLS(old); rerr != nil {
			err = errors.Join(err, fmt.Errorf("cannot restore the previous HTTPS setting: %w", rerr))
		}
		if restore != nil {
			err = errors.Join(err, restore())
		}
		return err
	}
	return nil
}

// --- HTTP API (admin) ---

type webTLSRequest struct {
	settings.WebTLS
	CertPEM string `json:"cert_pem,omitempty"`
	KeyPEM  string `json:"key_pem,omitempty"`
}

func (s *Server) getWebTLS(w http.ResponseWriter, r *http.Request) {
	if s.WebTLS == nil {
		jsonErr(w, http.StatusNotFound, ErrNotFound, "web HTTPS management is not enabled")
		return
	}
	writeJSON(w, s.WebTLS.Status())
}

func (s *Server) putWebTLS(w http.ResponseWriter, r *http.Request) {
	if s.WebTLS == nil {
		jsonErr(w, http.StatusNotFound, ErrNotFound, "web HTTPS management is not enabled")
		return
	}
	var req webTLSRequest
	if !decode(w, r, &req) {
		return
	}
	if err := s.WebTLS.ApplyAndSave(s.Settings, req.WebTLS, []byte(req.CertPEM), []byte(req.KeyPEM)); err != nil {
		httpErr(w, err.Error())
		return
	}
	writeJSON(w, s.WebTLS.Status())
}

func (s *Server) downloadWebTLSCert(w http.ResponseWriter, r *http.Request) {
	if s.WebTLS == nil {
		jsonErr(w, http.StatusNotFound, ErrNotFound, "web HTTPS management is not enabled")
		return
	}
	pemBytes := s.WebTLS.CertPEM()
	if len(pemBytes) == 0 {
		jsonErr(w, http.StatusNotFound, ErrNotFound, "the current mode has no downloadable certificate yet (an ACME certificate exists only after issuance)")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="logbell-web-tls.crt"`)
	w.Write(pemBytes)
}
