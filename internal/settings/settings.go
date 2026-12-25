// Package settings stores the config edited in the web console (rules, notification channels) as data/settings.json.
package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/githubflyideas/logbell/internal/notify"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/secret"
)

type Settings struct {
	Rules      []rules.Rule    `json:"rules"`
	Notify     []notify.Target `json:"notify"`
	SyslogAddr string          `json:"syslog_addr,omitempty"`
	SyslogTLS  *SyslogTLS      `json:"syslog_tls,omitempty"`
	FileWatch  *FileWatch      `json:"file_watch,omitempty"`
	WebTLS     *WebTLS         `json:"web_tls,omitempty"`
	Digest     *DigestConfig   `json:"digest,omitempty"`
}

// FileWatch holds the local multi-directory rsyslog file-watching settings; saving takes effect immediately.
type FileWatch struct {
	Enabled bool     `json:"enabled,omitempty"`
	Paths   []string `json:"paths,omitempty"`
}

// WebTLS holds the web console HTTPS settings, changed in the web UI and effective immediately (hot switch on the same port).
// Mode: off HTTP only / self self-signed (default) / upload uploaded certificate / acme Let's Encrypt automatic certificate.
// A missing field (old data directory) means it was never set in the web UI; startup follows the command-line behaviour (self-signed by default).
type WebTLS struct {
	Mode     string `json:"mode"`
	Domain   string `json:"domain,omitempty"`   // acme domain
	Email    string `json:"email,omitempty"`    // acme contact email
	Redirect bool   `json:"redirect,omitempty"` // Redirect HTTP requests to HTTPS (on by default for upload/acme, written explicitly on save)
}

// NormalizeWebTLS validates and normalizes the web HTTPS settings; invalid values never enter the system.
func NormalizeWebTLS(v WebTLS) (WebTLS, error) {
	v.Mode = strings.ToLower(strings.TrimSpace(v.Mode))
	v.Domain = strings.ToLower(strings.TrimSpace(v.Domain))
	v.Email = strings.TrimSpace(v.Email)
	switch v.Mode {
	case "off", "self", "upload", "acme":
	default:
		return v, fmt.Errorf("HTTPS mode must be off (HTTP only), self (self-signed), upload (uploaded certificate) or acme (Let's Encrypt), got %q", v.Mode)
	}
	if v.Mode == "acme" {
		if err := ValidateACMEDomain(v.Domain); err != nil {
			return v, err
		}
		at := strings.LastIndex(v.Email, "@")
		if at < 1 || strings.ContainsAny(v.Email, " \t") || !strings.Contains(v.Email[at+1:], ".") || strings.HasPrefix(v.Email[at+1:], ".") || strings.HasSuffix(v.Email, ".") {
			return v, fmt.Errorf("ACME contact email %q is malformed; expected a form such as admin@example.com (Let's Encrypt sends expiry notices to it)", v.Email)
		}
	}
	return v, nil
}

// ValidateACMEDomain validates an ACME domain: it must be a public domain name; IPs and localhost cannot be issued certificates,
// so explicitly suggest self-signed instead of letting the request fail silently in the background.
func ValidateACMEDomain(d string) error {
	d = strings.ToLower(strings.TrimSpace(d))
	if d == "" {
		return fmt.Errorf("ACME requires a domain name such as logbell.example.com; without a public domain use a self-signed certificate")
	}
	if net.ParseIP(d) != nil || d == "localhost" || strings.HasSuffix(d, ".local") || strings.HasSuffix(d, ".localhost") {
		return fmt.Errorf("%q is an IP address or local name, which Let's Encrypt cannot certify; use a self-signed certificate or a public domain that resolves to this host", d)
	}
	if !strings.Contains(d, ".") || strings.ContainsAny(d, " /:*?@") || strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") || strings.Contains(d, "..") {
		return fmt.Errorf("domain %q is malformed; expected a form such as logbell.example.com", d)
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("domain %q is malformed; expected a form such as logbell.example.com", d)
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return fmt.Errorf("domain %q has illegal characters; expected a form such as logbell.example.com", d)
			}
		}
	}
	return nil
}

// SetWebTLS saves the web HTTPS settings.
func (s *Store) SetWebTLS(v WebTLS) error {
	v, err := NormalizeWebTLS(v)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.cur.WebTLS
	cp := v
	s.cur.WebTLS = &cp
	if err := s.save(); err != nil {
		s.cur.WebTLS = old
		return err
	}
	return nil
}

// SyslogTLS holds the Syslog over TLS (RFC 5425) settings, changed in the web UI and effective after restart.
type SyslogTLS struct {
	Disabled      bool   `json:"disabled,omitempty"`       // Disable TLS receiving
	Addr          string `json:"addr,omitempty"`           // Listen address; empty means same host as Syslog, port 6514
	RequireClient bool   `json:"require_client,omitempty"` // mTLS: a client certificate is required
	ClientCA      string `json:"client_ca,omitempty"`      // Trusted client CA certificate (PEM)
}

// NormalizeSyslogAddr validates a Syslog listen address such as ":514" or "0.0.0.0:5514"; a bare port "5514" also works. Empty means use the default.
func NormalizeSyslogAddr(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	if n, err := strconv.Atoi(v); err == nil {
		v = ":" + strconv.Itoa(n)
	}
	host, port, err := net.SplitHostPort(v)
	n, perr := strconv.Atoi(port)
	if err != nil || perr != nil || n < 1 || n > 65535 || (host != "" && net.ParseIP(host) == nil) {
		return "", fmt.Errorf("the listen address must look like :514 or 0.0.0.0:5514 (port 1-65535)")
	}
	return v, nil
}

// SetSyslogAddr saves the Syslog listen address (effective after restart).
func (s *Store) SetSyslogAddr(v string) error {
	v, err := NormalizeSyslogAddr(v)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.cur.SyslogAddr
	s.cur.SyslogAddr = v
	if err := s.save(); err != nil {
		s.cur.SyslogAddr = old
		return err
	}
	return nil
}

func (s *Settings) fill() error {
	if s.Notify == nil {
		s.Notify = []notify.Target{}
	}
	if s.Rules == nil {
		s.Rules = []rules.Rule{}
	}
	v, err := NormalizeSyslogAddr(s.SyslogAddr)
	if err != nil {
		return err
	}
	s.SyslogAddr = v
	if s.WebTLS != nil {
		w, err := NormalizeWebTLS(*s.WebTLS)
		if err != nil {
			return err
		}
		s.WebTLS = &w
	}
	return rules.Validate(s.Rules)
}

type Store struct {
	path string
	box  *secret.Box
	mu   sync.Mutex
	cur  Settings
}

// secrets calls f on every credential field in the config (in place; the caller must copy first).
func (s *Settings) secrets(f func(string) (string, error)) error {
	var err error
	do := func(p *string) {
		if err == nil {
			*p, err = f(*p)
		}
	}
	for i := range s.Notify {
		do(&s.Notify[i].URL) // The webhook URL itself carries a token
		do(&s.Notify[i].Secret)
		for k, v := range s.Notify[i].Params { // Each channel's tokens, secrets, and token-bearing URLs
			if notify.IsSecretParam(s.Notify[i].Type, k) {
				nv, e := f(v)
				if err == nil {
					err = e
				}
				s.Notify[i].Params[k] = nv
			}
		}
	}
	return err
}

// clone deep-copies the parts secrets modifies.
func cloneTLS(v *SyslogTLS) *SyslogTLS {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

func cloneWebTLS(v *WebTLS) *WebTLS {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

func cloneFileWatch(v *FileWatch) *FileWatch {
	if v == nil {
		return nil
	}
	cp := *v
	cp.Paths = append([]string{}, v.Paths...)
	return &cp
}

func (s Settings) clone() Settings {
	s.SyslogTLS = cloneTLS(s.SyslogTLS)
	s.FileWatch = cloneFileWatch(s.FileWatch)
	s.WebTLS = cloneWebTLS(s.WebTLS)
	s.Notify = cloneNotify(s.Notify)
	return s
}

// cloneNotify deep-copies the channel list: Params is a map, and without copying, encryption or UI masking would mutate the stored config.
func cloneNotify(in []notify.Target) []notify.Target {
	out := append([]notify.Target{}, in...)
	for i, t := range out {
		if t.Params != nil {
			p := make(map[string]string, len(t.Params))
			for k, v := range t.Params {
				p[k] = v
			}
			out[i].Params = p
		}
	}
	return out
}

// Sealed returns a copy of the config with credentials encrypted (for backup download).
func (s *Store) Sealed() Settings {
	s.mu.Lock()
	c := s.cur.clone()
	s.mu.Unlock()
	_ = c.secrets(func(v string) (string, error) { return s.box.Seal(v), nil }) // Seal never fails, so secrets cannot either
	return c
}

// Unseal decrypts credentials in a backup, returning secret.ErrWrongKey on key mismatch. Plaintext values are accepted as-is.
func (s *Store) Unseal(n Settings) (Settings, error) {
	n = n.clone()
	return n, n.secrets(s.box.Open)
}

// Open reads the config; if the file does not exist it writes the default rules.
func Open(dir string) (*Store, error) {
	box, err := secret.Load(dir)
	if err != nil {
		return nil, fmt.Errorf("cannot read the configuration encryption key: %w", err)
	}
	s := &Store{path: filepath.Join(dir, "settings.json"), box: box}
	b, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		s.cur = Settings{Rules: DefaultRules()}
		if err := s.cur.fill(); err != nil { // Fill in defaults
			return nil, err
		}
		return s, s.save()
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &s.cur); err != nil {
		return nil, err
	}
	plain := false // Credentials stored in plaintext by older versions: encrypt and rewrite immediately after reading
	if err := s.cur.secrets(func(v string) (string, error) {
		plain = plain || (v != "" && !secret.Sealed(v))
		return s.box.Open(v)
	}); err != nil {
		return nil, err
	}
	renamed := renameLegacySeedRules(s.cur.Rules)
	if err := s.cur.fill(); err != nil {
		return nil, err
	}
	if plain || renamed {
		return s, s.save()
	}
	return s, nil
}

func (s *Store) Get() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Settings{Rules: append([]rules.Rule{}, s.cur.Rules...), Notify: cloneNotify(s.cur.Notify), SyslogAddr: s.cur.SyslogAddr, SyslogTLS: cloneTLS(s.cur.SyslogTLS), FileWatch: cloneFileWatch(s.cur.FileWatch), WebTLS: cloneWebTLS(s.cur.WebTLS), Digest: cloneDigest(s.cur.Digest)}
}

// Replace swaps the current config for a whole config (e.g. backup restore); if validation fails, nothing changes.
func (s *Store) Replace(n Settings) (Settings, error) {
	renameLegacySeedRules(n.Rules)
	if err := n.fill(); err != nil {
		return Settings{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.cur
	s.cur = n
	if err := s.save(); err != nil {
		s.cur = old
		return Settings{}, err
	}
	return n, nil
}

func (s *Store) SetRules(r []rules.Rule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.cur.Rules
	s.cur.Rules = append([]rules.Rule{}, r...)
	if err := s.save(); err != nil {
		s.cur.Rules = old
		return err
	}
	return nil
}

func (s *Store) SetNotify(t []notify.Target) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.cur.Notify
	s.cur.Notify = cloneNotify(t)
	if err := s.save(); err != nil {
		s.cur.Notify = old
		return err
	}
	return nil
}

// save writes a temp file then renames it, avoiding corruption from a power loss mid-write.
func (s *Store) save() error {
	c := s.cur.clone()
	_ = c.secrets(func(v string) (string, error) { return s.box.Seal(v), nil }) // Seal never fails, so secrets cannot either
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	return writeFileSync(tmp, s.path, b)
}

// writeFileSync writes a temp file, fsyncs, and renames; on power loss it is either the old file or the new one.
func writeFileSync(tmp, path string, b []byte) error {
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	return os.Rename(tmp, path)
}

// SetSyslogTLS saves the Syslog over TLS settings (effective after restart). Address and CA format are validated here,
// and invalid values never enter the system: the address looks like :6514, the CA must be a PEM certificate, and the CA is required when client certificates are required.
func (s *Store) SetSyslogTLS(v SyslogTLS) error {
	addr, err := NormalizeSyslogAddr(v.Addr)
	if err != nil {
		return err
	}
	v.Addr = addr
	v.ClientCA = strings.TrimSpace(v.ClientCA)
	if v.ClientCA != "" && !strings.Contains(v.ClientCA, "BEGIN CERTIFICATE") {
		return fmt.Errorf("the client CA must be a PEM certificate (starting with -----BEGIN CERTIFICATE-----)")
	}
	if v.RequireClient && v.ClientCA == "" {
		return fmt.Errorf("a client CA certificate is required when client certificates are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.cur.SyslogTLS
	cp := v
	s.cur.SyslogTLS = &cp
	if err := s.save(); err != nil {
		s.cur.SyslogTLS = old
		return err
	}
	return nil
}

// SetFileWatch saves the local rsyslog file-watching config (effective immediately).
func (s *Store) SetFileWatch(v FileWatch) error {
	clean := make([]string, 0, len(v.Paths))
	for _, p := range v.Paths {
		p = strings.TrimSpace(p)
		if p != "" {
			clean = append(clean, p)
		}
	}
	v.Paths = clean
	if v.Enabled && len(v.Paths) == 0 {
		return fmt.Errorf("enter at least one directory or file path to enable file watching")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.cur.FileWatch
	s.cur.FileWatch = cloneFileWatch(&v)
	if err := s.save(); err != nil {
		s.cur.FileWatch = old
		return err
	}
	return nil
}

// DigestConfig holds the pre-notification storm-aggregation settings edited in the web console.
// A nil Digest in settings.json uses defaults (Enabled=true, WaitSec=15, IntervalSec=60).
type DigestConfig struct {
	Enabled     bool `json:"enabled"`
	WaitSec     int  `json:"wait_sec"`
	IntervalSec int  `json:"interval_sec"`
}

// DefaultDigest returns the default storm-digest settings.
func DefaultDigest() DigestConfig {
	return DigestConfig{Enabled: true, WaitSec: 15, IntervalSec: 60}
}

func cloneDigest(d *DigestConfig) *DigestConfig {
	if d == nil {
		return nil
	}
	cp := *d
	return &cp
}

// NormalizeDigest validates and normalizes alert digest settings.
func NormalizeDigest(d DigestConfig) (DigestConfig, error) {
	if d.WaitSec < 0 || d.WaitSec > 300 {
		return d, fmt.Errorf("initial digest wait must be between 0 and 300 seconds")
	}
	if d.IntervalSec < 5 || d.IntervalSec > 3600 {
		return d, fmt.Errorf("ongoing digest interval must be between 5 and 3600 seconds")
	}
	if d.Enabled && d.WaitSec == 0 {
		d.WaitSec = 15
	}
	return d, nil
}

// SetDigest validates, persists, and saves the alert digest configuration.
func (s *Store) SetDigest(v DigestConfig) error {
	norm, err := NormalizeDigest(v)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.cur.Digest
	s.cur.Digest = cloneDigest(&norm)
	if err := s.save(); err != nil {
		s.cur.Digest = old
		return err
	}
	return nil
}
