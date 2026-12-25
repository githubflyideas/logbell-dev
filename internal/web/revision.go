package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sync"
)

// ErrStale means the list on the server is no longer the one the client read.
const ErrStale = "stale_revision"

// revisions makes the ETag of a list that clients replace as a whole (rules, notification
// channels). A client that sends it back in If-Match cannot overwrite a change it has not
// seen, nor save a list it never loaded. Without If-Match a PUT replaces the list
// unconditionally, as it always did, so existing scripts keep working.
type revisions struct {
	once sync.Once
	key  [32]byte
}

// tag is keyed with a random value per process: channel lists hold credentials, and a plain
// hash of them would let anyone who sees the header test guesses.
func (v *revisions) tag(list any) string {
	v.once.Do(func() { _, _ = rand.Read(v.key[:]) }) // crypto/rand.Read never returns an error
	m := hmac.New(sha256.New, v.key[:])
	_ = json.NewEncoder(m).Encode(list) // plain structs, and a hash never fails to write
	return `"` + hex.EncodeToString(m.Sum(nil)[:16]) + `"`
}

// current reports whether the client may replace list, and answers the request itself when it may not.
func (v *revisions) current(w http.ResponseWriter, r *http.Request, list any) bool {
	want := r.Header.Get("If-Match")
	if want == "" || want == "*" || want == v.tag(list) {
		return true
	}
	jsonErr(w, http.StatusPreconditionFailed, ErrStale, "someone else changed this list in the meantime; load it again and repeat the change")
	return false
}
