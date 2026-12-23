package portmon

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/githubflyideas/logbell/internal/secret"
)

const (
	testCommunity = "c0mmunity-Str1ng"
	testAuthPass  = "auth-Pass-2026"
	testPrivPass  = "priv-Pass-2026"
)

func sealedFixture() []DeviceConfig {
	return []DeviceConfig{
		{ID: "v2", Name: "edge", Addr: "10.0.0.1", Community: testCommunity, Enabled: true},
		{ID: "v3", Name: "core", Addr: "10.0.0.2", SNMPVersion: "v3", V3User: "monitor",
			V3AuthProto: "sha256", V3AuthPass: testAuthPass, V3PrivProto: "aes128", V3PrivPass: testPrivPass, Enabled: true},
	}
}

func assertNoPlaintext(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{testCommunity, testAuthPass, testPrivPass} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("%s holds the credential %q in plaintext:\n%s", path, s, raw)
		}
	}
	if n := strings.Count(string(raw), "enc:v1:"); n != 4 { // the v3 device keeps the default "public" community too
		t.Fatalf("%d sealed values on disk, want 4:\n%s", n, raw)
	}
}

func assertCredentials(t *testing.T, m *Monitor) {
	t.Helper()
	v2 := m.ResolveCredentials("v2", "10.0.0.1", 0, Credentials{})
	v3 := m.ResolveCredentials("v3", "10.0.0.2", 0, Credentials{Version: "v3"})
	if v2.Community != testCommunity || v3.AuthPass != testAuthPass || v3.PrivPass != testPrivPass {
		t.Fatalf("credentials after load: v2=%+v v3=%+v", v2, v3)
	}
}

// Community strings and v3 passwords never reach the disk in plaintext,
// and a fresh process reads them back.
func TestCredentialsSealedOnDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "portmon.json")
	if err := New(path).Save(sealedFixture()); err != nil {
		t.Fatal(err)
	}
	assertNoPlaintext(t, path)
	m := New(path)
	if err := m.Load(); err != nil {
		t.Fatal(err)
	}
	assertCredentials(t, m)
}

// Releases up to v2.5.0 wrote credentials in plaintext. Such a file still
// loads, and is rewritten sealed at once rather than on the next edit.
func TestPlaintextConfigSealedOnLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "portmon.json")
	legacy := `[
  {"id": "v2", "name": "edge", "addr": "10.0.0.1", "community": "` + testCommunity + `", "enabled": true,
   "interval_sec": 60, "confirm": 2, "ports": []},
  {"id": "v3", "name": "core", "addr": "10.0.0.2", "community": "public", "snmp_version": "v3", "v3_user": "monitor",
   "v3_auth_proto": "sha256", "v3_auth_pass": "` + testAuthPass + `", "v3_priv_proto": "aes128", "v3_priv_pass": "` + testPrivPass + `",
   "enabled": true, "interval_sec": 60, "confirm": 2, "ports": []}
]`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	m := New(path)
	if err := m.Load(); err != nil {
		t.Fatal(err)
	}
	assertCredentials(t, m)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{testCommunity, testAuthPass, testPrivPass, `"public"`} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("plaintext %s survived the load:\n%s", s, raw)
		}
	}
	again := New(path)
	if err := again.Load(); err != nil {
		t.Fatal(err)
	}
	assertCredentials(t, again)
}

// A config restored without its secret.key cannot be read; Load says so
// rather than starting with blank credentials.
func TestForeignKeyFailsLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "portmon.json")
	if err := New(path).Save(sealedFixture()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "secret.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := secret.Load(dir); err != nil { // another instance's key
		t.Fatal(err)
	}
	if err := New(path).Load(); !errors.Is(err, secret.ErrWrongKey) {
		t.Fatalf("Load with a foreign key: %v, want ErrWrongKey", err)
	}
}
