package settings

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/githubflyideas/logbell/internal/notify"
)

func TestOpenDefaultsAndPersist(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := s.Get()
	if len(g.Rules) == 0 || g.Notify == nil {
		t.Fatalf("first startup should write the default config: %+v", g)
	}
	fi, _ := os.Stat(filepath.Join(dir, "settings.json"))
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("config file contains passwords; permissions should be 0600: %v", fi.Mode())
	}
	if err := s.SetNotify([]notify.Target{{Name: "n", Type: "webhook", URL: "https://x"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRules(g.Rules[:1]); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	g2 := s2.Get()
	if len(g2.Rules) != 1 || len(g2.Notify) != 1 {
		t.Fatalf("config should persist after restart: %+v", g2)
	}
}

func TestOpenRejectsBadFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "settings.json"), []byte("{bad"), 0o600)
	if _, err := Open(dir); err == nil {
		t.Fatal("a corrupt config file should error instead of being silently overwritten")
	}
	os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"devices":[{"addr":"1.1.1.1","community":"c"},{"addr":"1.1.1.1","community":"c"}],"smart":{"enabled":false},"report":{"enabled":true}}`), 0o600)
	if _, err := Open(dir); err != nil {
		t.Fatalf("legacy config for features removed in v2 must not block startup: %v", err)
	}
}

func TestSetSyslogTLSValidation(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetSyslogTLS(SyslogTLS{Addr: "bad addr"}); err == nil {
		t.Fatal("an invalid address should be rejected")
	}
	if err := s.SetSyslogTLS(SyslogTLS{RequireClient: true}); err == nil {
		t.Fatal("requiring a client certificate without a CA should be rejected")
	}
	if err := s.SetSyslogTLS(SyslogTLS{ClientCA: "hello"}); err == nil {
		t.Fatal("a CA that is not PEM should be rejected")
	}
	ca := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
	if err := s.SetSyslogTLS(SyslogTLS{Addr: "6514", RequireClient: true, ClientCA: ca}); err != nil {
		t.Fatal(err)
	}
	got := s.Get().SyslogTLS
	if got == nil || got.Addr != ":6514" || !got.RequireClient {
		t.Fatalf("got=%+v", got)
	}
	if err := s.SetSyslogTLS(SyslogTLS{Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if !s.Get().SyslogTLS.Disabled {
		t.Fatal("disabled was not saved")
	}
}
