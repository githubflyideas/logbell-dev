package web

import (
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/githubflyideas/logbell/internal/auth"
	"github.com/githubflyideas/logbell/internal/portmon"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/settings"
)

// Input describes the state of one ingestion method, for display on the System page.
type Input struct {
	Name        string `json:"name"`                  // syslog / syslog-tls
	Addr        string `json:"addr"`                  // listen address; empty means not enabled
	Detail      string `json:"detail,omitempty"`      // reason enabling failed, etc.
	Fingerprint string `json:"fingerprint,omitempty"` // TLS certificate SHA-256 fingerprint, for checking on the device
	MTLS        bool   `json:"mtls,omitempty"`        // whether a client certificate is required
	// SendHost is the host address switches should send logs to (derived from the address used to reach the console; see sendHost); filled in only in API responses.
	SendHost string `json:"send_host,omitempty"`
}

// Inputs holds the state of each ingestion method; listener goroutines may update it concurrently.
type Inputs struct {
	mu   sync.Mutex
	list []Input
}

// Add registers an ingestion method and returns its index.
func (in *Inputs) Add(x Input) int {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.list = append(in.list, x)
	return len(in.list) - 1
}

// Fail records why an ingestion method failed to start.
func (in *Inputs) Fail(i int, detail string) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if i >= 0 && i < len(in.list) {
		in.list[i].Detail = detail
	}
}

// SetFingerprint records the TLS certificate fingerprint for display on the System page.
func (in *Inputs) SetFingerprint(i int, fp string) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if i >= 0 && i < len(in.list) {
		in.list[i].Fingerprint = fp
	}
}

// List returns a copy.
func (in *Inputs) List() []Input {
	if in == nil {
		return []Input{}
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	return append([]Input{}, in.list...)
}

// Backup is the backup file format: settings (credentials encrypted; restoring to another instance also requires copying secret.key) accounts (password hashes only) and SNMP devices. Logs and the audit log are backed up separately as files.
type Backup struct {
	Product  string            `json:"product"`
	Format   int               `json:"format"`
	Created  time.Time         `json:"created"`
	Settings settings.Settings `json:"settings"`
	Users    []auth.User       `json:"users,omitempty"` // the tokens field in old backups is ignored: API tokens have been removed
	// Devices polled over SNMP. Backups up to 3.7.2 do not have them: null leaves the current ones alone, an empty list removes them.
	PortMon []portmon.DeviceConfig `json:"portmon"`
}

// maxBackup limits a backup file. It is larger than other requests, because a switch can have hundreds of ports.
const maxBackup = 16 << 20

func (s *Server) backup(w http.ResponseWriter, r *http.Request) {
	b := Backup{Product: "Logbell", Format: 1, Created: time.Now().UTC(), Settings: s.Settings.Sealed(), Users: s.Auth.Export()}
	if s.PortMon != nil {
		devs, err := s.PortMon.Export()
		if err != nil {
			jsonErr(w, http.StatusInternalServerError, ErrInternal, "cannot encrypt the SNMP credentials: "+err.Error())
			return
		}
		b.PortMon = devs
	}
	w.Header().Set("Content-Disposition", `attachment; filename="logbell-backup-`+time.Now().Format("20060102-150405")+`.json"`)
	sess := sessionOf(r)
	s.Audit.Add(sess.User, clientIP(r), "download configuration backup", "", "ok", "")
	writeJSON(w, b)
}

// restore restores a backup: validate it fully first, then replace the settings in one go and hot-reload, and the SNMP devices; accounts are replaced only if the backup contains a usable admin.
func (s *Server) restore(w http.ResponseWriter, r *http.Request) {
	var b Backup
	if !decodeUpTo(w, r, &b, maxBackup) {
		return
	}
	if b.Product != "Logbell" || b.Format != 1 {
		httpErr(w, "not a Logbell backup file, or an unsupported version")
		return
	}
	plain, err := s.Settings.Unseal(b.Settings)
	if err != nil {
		httpErr(w, err.Error())
		return
	}
	devices := s.PortMon != nil && b.PortMon != nil
	if devices {
		if b.PortMon, err = s.PortMon.Import(b.PortMon); err != nil {
			httpErr(w, err.Error())
			return
		}
	}
	if err := s.applySettings(plain); err != nil {
		httpErr(w, err.Error())
		return
	}
	if devices {
		s.portsMu.Lock()
		err := s.PortMon.Save(b.PortMon)
		s.portsMu.Unlock()
		if err != nil {
			httpErr(w, "the configuration was restored but the SNMP devices were not: "+err.Error())
			return
		}
	}
	users := false
	if len(b.Users) > 0 {
		if err := s.Auth.Import(b.Users); err != nil {
			httpErr(w, "the configuration was restored but the accounts were not: "+err.Error())
			return
		}
		users = true
	}
	writeJSON(w, map[string]bool{"settings": true, "users": users, "portmon": devices})
}

// applySettings validates and replaces the whole settings document, then hot-reloads it into each module.
func (s *Server) applySettings(n settings.Settings) error {
	if err := rules.NewEngine().Load(n.Rules); err != nil {
		return err
	}
	s.editMu.Lock()
	defer s.editMu.Unlock()
	got, err := s.Settings.Replace(n)
	if err != nil {
		return errors.New("invalid configuration: " + err.Error())
	}
	if err := s.Engine.Load(got.Rules); err != nil {
		return err
	}
	s.Store.SyncRules(got.Rules, time.Now())
	if s.FileTailer != nil {
		fw := settings.FileWatch{}
		if got.FileWatch != nil {
			fw = *got.FileWatch
		}
		s.FileTailer.Reload(fw.Enabled, fw.Paths)
	}
	if s.OnDigestChange != nil {
		d := settings.DefaultDigest()
		if got.Digest != nil {
			d = *got.Digest
		}
		s.OnDigestChange(d)
	}
	// The Web HTTPS settings in the backup take effect too; if the certificate files are not in the backup (e.g. an upload restored onto a new machine),
	// keep the current mode and warn on the System page; after a restart it falls back to self-signed and never locks out the console.
	if s.WebTLS != nil && !s.WebTLS.Locked && got.WebTLS != nil {
		if err := s.WebTLS.apply(*got.WebTLS, nil, nil); err != nil {
			s.WebTLS.mu.Lock()
			s.WebTLS.warnings = append(s.WebTLS.warnings, "the HTTPS setting in the backup cannot be enabled (certificate files are not part of the backup); the current mode is kept: "+err.Error())
			s.WebTLS.mu.Unlock()
		}
	}
	return nil
}
