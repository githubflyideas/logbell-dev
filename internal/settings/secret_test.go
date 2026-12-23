package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/githubflyideas/logbell/internal/notify"
	"github.com/githubflyideas/logbell/internal/secret"
)

func TestSecretsEncryptedAtRest(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.SetNotify([]notify.Target{{Name: "n", Type: "webhook", URL: "https://hook.example/TOKEN-ABC", Secret: "SIGN-123"}})
	raw, _ := os.ReadFile(filepath.Join(dir, "settings.json"))
	for _, p := range []string{"TOKEN-ABC", "SIGN-123", strings.Repeat("T", 30)} {
		if strings.Contains(string(raw), p) {
			t.Fatalf("plaintext %s found in config file", p)
		}
	}
	s2, err := Open(dir)
	if err != nil || s2.Get().Notify[0].Secret != "SIGN-123" {
		t.Fatalf("should decrypt after restart: %v", err)
	}
	// The backup is ciphertext; it is decrypted on restore.
	b := s2.Sealed()
	if !secret.Sealed(b.Notify[0].Secret) || s2.Get().Notify[0].Secret != "SIGN-123" {
		t.Fatal("Sealed must not change the current config")
	}
	if u, err := s2.Unseal(b); err != nil || u.Notify[0].URL != "https://hook.example/TOKEN-ABC" {
		t.Fatal(err)
	}
	other, _ := Open(t.TempDir())
	if _, err := other.Unseal(b); err != secret.ErrWrongKey {
		t.Fatalf("ciphertext from another instance should error: %v", err)
	}
}

func TestPlaintextMigration(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"notify":[{"enabled":true,"name":"n","type":"webhook","url":"https://hook.example/old-plain","secret":"old-sign"}]}`), 0o600)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Get().Notify[0].Secret != "old-sign" {
		t.Fatal("should read legacy plaintext")
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "settings.json"))
	if strings.Contains(string(raw), "old-plain") || strings.Contains(string(raw), "old-sign") {
		t.Fatal("should encrypt and rewrite immediately after startup")
	}
	os.WriteFile(filepath.Join(dir, "secret.key"), make([]byte, 32), 0o600) // Key changed
	if _, err := Open(dir); err == nil {
		t.Fatal("a wrong key should refuse startup instead of using ciphertext as credentials")
	}
}

// Tokens in new-style channels (params) are likewise encrypted on disk and decrypted after restart; non-secret fields stay plaintext; Get returns a copy.
func TestChannelParamsSealedAtRest(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	s.SetNotify([]notify.Target{{Name: "tg", Type: "telegram", Enabled: true, Params: map[string]string{"bot_token": "123:TOPSECRET", "chat_id": "-1001"}}})
	raw, _ := os.ReadFile(filepath.Join(dir, "settings.json"))
	if strings.Contains(string(raw), "TOPSECRET") || !strings.Contains(string(raw), "-1001") {
		t.Fatalf("token should be encrypted and chat id visible: %s", raw)
	}
	s2, err := Open(dir)
	if err != nil || s2.Get().Notify[0].Params["bot_token"] != "123:TOPSECRET" {
		t.Fatalf("should decrypt after restart: %v", err)
	}
	s2.Get().Notify[0].Params["bot_token"] = "changed"
	if s2.Get().Notify[0].Params["bot_token"] != "123:TOPSECRET" {
		t.Fatal("Get should return a copy")
	}
	if u, err := s2.Unseal(s2.Sealed()); err != nil || u.Notify[0].Params["bot_token"] != "123:TOPSECRET" {
		t.Fatalf("backup round trip: %v", err)
	}
}
