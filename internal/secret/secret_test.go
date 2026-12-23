package secret

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSealOpen(t *testing.T) {
	dir := t.TempDir()
	b, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "secret.key")); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("key permissions %v", fi.Mode())
	}
	c := b.Seal("public")
	if !Sealed(c) || c == b.Seal("public") {
		t.Fatal("should be encrypted and random each time")
	}
	if b.Seal(c) != c || b.Seal("") != "" {
		t.Fatal("encrypted or empty values should be returned unchanged")
	}
	if p, err := b.Open(c); err != nil || p != "public" {
		t.Fatal(p, err)
	}
	if p, _ := b.Open("plain"); p != "plain" {
		t.Fatal("plaintext should be returned unchanged")
	}
	b2, _ := Load(dir) // reloading uses the same key
	if p, err := b2.Open(c); err != nil || p != "public" {
		t.Fatal("should decrypt after restart")
	}
	other, _ := Load(t.TempDir())
	for _, bad := range []string{c, prefix + "!!!", prefix + "AAAA"} {
		if _, err := other.Open(bad); err != ErrWrongKey {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	os.WriteFile(filepath.Join(dir, "secret.key"), []byte("short"), 0o600)
	if _, err := Load(dir); err == nil {
		t.Fatal("a damaged key should fail")
	}
	if _, err := Load(filepath.Join(dir, "missing", "x")); err == nil {
		t.Fatal("a missing directory should fail")
	}
}
