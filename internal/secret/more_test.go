package secret

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestKeyFileLifecycle(t *testing.T) {
	dir := t.TempDir()
	a, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "secret.key")
	st, err := os.Stat(path)
	if err != nil || st.Size() != 32 {
		t.Fatalf("key file: %v %v", st, err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", st.Mode().Perm())
	}
	c := a.Seal("hello")
	b, err := Load(dir) // second start reads the same key
	if err != nil {
		t.Fatal(err)
	}
	if got, err := b.Open(c); err != nil || got != "hello" {
		t.Fatalf("reload: %q %v", got, err)
	}
	other := t.TempDir()
	x, _ := Load(other)
	if _, err := x.Open(c); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("another instance's key must not open it: %v", err)
	}
}

func TestLoadRejectsBadKeyFiles(t *testing.T) {
	for _, size := range []int{0, 1, 16, 31, 33, 64} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "secret.key"), bytes.Repeat([]byte{7}, size), 0o600)
		if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "32") {
			t.Errorf("size %d: %v", size, err)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Error("missing directory")
	}
	if _, err := New(make([]byte, 5)); err == nil {
		t.Error("short key")
	}
}

func TestSealProperties(t *testing.T) {
	b, _ := New(bytes.Repeat([]byte{1}, 32))
	for _, plain := range []string{"x", "password with spaces", strings.Repeat("a", 10000), "enc:v2:not ours", "\x00\x01", "https://oapi.dingtalk.com/robot/send?access_token=abc"} {
		c := b.Seal(plain)
		if c == plain || !Sealed(c) {
			t.Errorf("%q not sealed", plain)
		}
		if strings.Contains(c, plain) && len(plain) > 3 {
			t.Errorf("ciphertext contains the plaintext: %q", plain)
		}
		if got, err := b.Open(c); err != nil || got != plain {
			t.Errorf("round trip %q: %q %v", plain, got, err)
		}
		if b.Seal(plain) == c {
			t.Errorf("two seals of %q are identical: the nonce is not random", plain)
		}
		if b.Seal(c) != c {
			t.Errorf("sealing a ciphertext must be a no-op")
		}
	}
	if b.Seal("") != "" {
		t.Error("empty stays empty")
	}
	if got, err := b.Open(""); err != nil || got != "" {
		t.Error("open empty")
	}
	if got, err := b.Open("plain old value"); err != nil || got != "plain old value" {
		t.Error("an unsealed value is returned as is so old configs keep working")
	}
}

func TestOpenRejectsDamagedCiphertext(t *testing.T) {
	b, _ := New(bytes.Repeat([]byte{2}, 32))
	c := b.Seal("secret value")
	body := c[len(prefix):]
	bad := []string{
		prefix,                           // nothing after the prefix
		prefix + "!!!notbase64!!!",       // not base64
		prefix + body[:10],               // shorter than a nonce
		prefix + body[:len(body)-4],      // truncated tag
		prefix + body + "AAAA",           // appended bytes
		prefix + flip(body, 0),           // nonce changed
		prefix + flip(body, len(body)-2), // tag changed
	}
	for i, s := range bad {
		if got, err := b.Open(s); !errors.Is(err, ErrWrongKey) || got != "" {
			t.Errorf("case %d: %q %v", i, got, err)
		}
	}
}

func flip(s string, i int) string {
	r := []byte(s)
	if r[i] == 'A' {
		r[i] = 'B'
	} else {
		r[i] = 'A'
	}
	return string(r)
}

func FuzzOpenNeverPanics(f *testing.F) {
	b, _ := New(bytes.Repeat([]byte{3}, 32))
	f.Add(b.Seal("x"))
	f.Add(prefix)
	f.Add("")
	f.Add(prefix + "////")
	f.Fuzz(func(t *testing.T, s string) {
		got, err := b.Open(s)
		if err != nil && got != "" {
			t.Fatalf("an error must come with an empty value: %q", got)
		}
	})
}
