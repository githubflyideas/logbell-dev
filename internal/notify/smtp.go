package notify

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// smtpRoots is for tests only: roots for self-signed certificates. In production it is nil and the system roots are used.
var smtpRoots *x509.CertPool

var hostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

// SMTP requires real mailboxes (with @); local usernames only make sense for the mail-command channel.
func smtpAddr(s string) bool { return rcptRE.MatchString(s) && strings.Contains(s, "@") }

func splitServer(s string) (host, port string, err error) {
	host, port, err = net.SplitHostPort(strings.TrimSpace(s))
	if err != nil {
		return "", "", fmt.Errorf("the server must be written as host:port, for example smtp.example.com:587")
	}
	if n, e := strconv.Atoi(port); e != nil || n < 1 || n > 65535 {
		return "", "", fmt.Errorf("invalid port: %q", port)
	}
	if net.ParseIP(host) == nil && !hostRE.MatchString(host) {
		return "", "", fmt.Errorf("invalid server host name: %q", host)
	}
	return host, port, nil
}

func validateSMTP(t Target) error {
	if _, _, err := splitServer(t.Server); err != nil {
		return err
	}
	if !smtpAddr(t.From) {
		return fmt.Errorf("the sender must be a full email address, for example logbell@example.com")
	}
	rc, err := Recipients(t.URL)
	if err != nil {
		return err
	}
	for _, r := range rc {
		if !smtpAddr(r) {
			return fmt.Errorf("recipient %q must be a full email address (SMTP does not accept local user names)", r)
		}
	}
	switch t.TLS {
	case "", "starttls", "tls", "none":
	default:
		return fmt.Errorf("invalid encryption mode: %q", t.TLS)
	}
	if strings.ContainsAny(t.User, "\r\n\x00") || len(t.User) > 254 {
		return fmt.Errorf("invalid sign-in account")
	}
	return nil
}

// smtpMessage assembles the whole message. Sender and recipients in the headers have passed a whitelist, the subject has control characters stripped and is RFC 2047 encoded,
// and the body is base64, so no characters in the content can inject new headers or end DATA early.
func smtpMessage(from string, to []string, subject, body string, now time.Time) []byte {
	var b strings.Builder
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + strings.Join(to, ", ") + "\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", subject) + "\r\n")
	b.WriteString("Date: " + now.Format(time.RFC1123Z) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	enc := base64.StdEncoding.EncodeToString([]byte(body))
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc + "\r\n")
	return []byte(b.String())
}

func sendSMTP(t Target, text string) error {
	if err := validateSMTP(t); err != nil {
		return err
	}
	host, port, _ := splitServer(t.Server) // validateSMTP above already rejected a bad server
	to, _ := Recipients(t.URL)             // and bad recipients
	mode := t.TLS
	if mode == "" {
		mode = "starttls"
	}
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: smtpRoots}
	d := &net.Dialer{Timeout: 15 * time.Second}
	addr := net.JoinHostPort(host, port)
	var conn net.Conn
	var err error
	if mode == "tls" {
		conn, err = tls.DialWithDialer(d, "tcp", addr, cfg)
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("cannot connect to %s: %v", addr, err)
	}
	defer func() { _ = conn.Close() }() // c.Quit or c.Close has already ended the session
	if err := conn.SetDeadline(time.Now().Add(45 * time.Second)); err != nil {
		return fmt.Errorf("cannot set the SMTP timeout: %v", err)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("SMTP handshake failed: %v", err)
	}
	defer func() { _ = c.Close() }() // after a successful Quit this only reports the already-closed connection
	if mode == "starttls" {
		// If the server does not support it, fail; never fall back to plaintext, or a downgrade attack would take the password.
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("the server does not support STARTTLS; for an internal relay choose no encryption")
		}
		if err := c.StartTLS(cfg); err != nil {
			return fmt.Errorf("STARTTLS failed: %v", err)
		}
	}
	if t.User != "" {
		// PlainAuth only sends the password over TLS or loopback; otherwise it refuses on its own.
		if err := c.Auth(smtp.PlainAuth("", t.User, t.Secret, host)); err != nil {
			return fmt.Errorf("sign-in failed: %v", err)
		}
	}
	if err := c.Mail(t.From); err != nil {
		return fmt.Errorf("sender rejected: %v", err)
	}
	for _, r := range to {
		if err := c.Rcpt(r); err != nil {
			return fmt.Errorf("recipient %s rejected: %v", r, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(smtpMessage(t.From, to, subjectOf(text), text, time.Now())); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("delivery failed: %v", err)
	}
	return c.Quit()
}
