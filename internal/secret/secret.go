// Package secret encrypts credentials stored in config files (webhook URLs, signing keys, notification credentials).
//
// The key is secret.key in the data directory (32 random bytes, 0600), generated on first start. A leaked config or backup alone does not expose credentials;
// key plus config together cannot be protected — the limit for a single-host program without an external key manager.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const prefix = "enc:v1:"

// ErrWrongKey means the ciphertext was not encrypted with the current key (e.g. a backup restored from another instance).
var ErrWrongKey = errors.New("cannot decrypt the credential: the ciphertext was not sealed with this instance's secret.key (copy secret.key when migrating from another instance)")

// Box encrypts and decrypts with AES-256-GCM.
type Box struct{ aead cipher.AEAD }

// Load reads the key from the data directory, generating it if absent.
func Load(dir string) (*Box, error) {
	path := filepath.Join(dir, "secret.key")
	key, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		key = make([]byte, 32)
		rand.Read(key)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(key); err != nil {
			return nil, errors.Join(err, f.Close())
		}
		if err := f.Sync(); err != nil {
			return nil, errors.Join(err, f.Close())
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("%s must be 32 bytes long, got %d", path, len(key))
	}
	return New(key)
}

// New creates a Box from a given 32-byte key.
func New(key []byte) (*Box, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	return &Box{aead: g}, nil
}

// Sealed reports whether a string is already ciphertext.
func Sealed(s string) bool { return strings.HasPrefix(s, prefix) }

// Seal encrypts; empty and already-encrypted values pass through unchanged.
func (b *Box) Seal(s string) string {
	if s == "" || Sealed(s) {
		return s
	}
	nonce := make([]byte, b.aead.NonceSize())
	rand.Read(nonce)
	return prefix + base64.RawStdEncoding.EncodeToString(b.aead.Seal(nonce, nonce, []byte(s), nil))
}

// Open decrypts; plaintext (old-version config) passes through and is encrypted on next save.
func (b *Box) Open(s string) (string, error) {
	if !Sealed(s) {
		return s, nil
	}
	raw, err := base64.RawStdEncoding.DecodeString(s[len(prefix):])
	if err != nil || len(raw) < b.aead.NonceSize() {
		return "", ErrWrongKey
	}
	n := b.aead.NonceSize()
	p, err := b.aead.Open(nil, raw[:n], raw[n:], nil)
	if err != nil {
		return "", ErrWrongKey
	}
	return string(p), nil
}
