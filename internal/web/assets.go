package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"
)

// The console's own files. They were sent whole and marked "never store", so every page load fetched some
// 350 KB again, which takes seconds over a VPN. Now a browser keeps them and asks whether they changed. The
// tag is a hash of the content, so a page can never mix the files of two versions.

type pageFile struct {
	ctype, tag  string
	plain, gzip []byte
}

var pageFiles = sync.OnceValue(func() map[string]*pageFile {
	out := map[string]*pageFile{}
	_ = fs.WalkDir(static, "static", func(p string, d fs.DirEntry, err error) error { // embedded files do not fail
		if err != nil || d.IsDir() {
			return err
		}
		b, err := static.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		a := &pageFile{plain: b, tag: hex.EncodeToString(sum[:12]), ctype: map[string]string{".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
			".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}[path.Ext(p)]}
		var z bytes.Buffer
		zw := gzip.NewWriter(&z)
		_, _ = zw.Write(b) // a bytes.Buffer takes everything
		_ = zw.Close()     // same
		a.gzip = z.Bytes()
		out[strings.TrimPrefix(p, "static")] = a
		return nil
	})
	out["/"] = out["/index.html"]
	return out
})

// serveAsset answers for one of the console's files, and reports whether there is one of that name.
func serveAsset(w http.ResponseWriter, r *http.Request) bool {
	a := pageFiles()[r.URL.Path]
	if a == nil || r.URL.Path == "/index.html" { // the file server sends that one to /
		return false
	}
	h := w.Header()
	h.Set("Content-Type", a.ctype)
	h.Set("Cache-Control", "no-cache") // keep it, but ask every time
	h.Add("Vary", "Accept-Encoding")
	body, tag := a.plain, a.tag
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		body, tag = a.gzip, a.tag+"-z"
		h.Set("Content-Encoding", "gzip")
	}
	h.Set("ETag", `"`+tag+`"`)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
	return true
}
