package web

import (
	"bufio"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/settings"
)

func (c *client) file(path string, header ...string) (*http.Response, string) {
	c.e.t.Helper()
	req, _ := http.NewRequest("GET", c.e.srv.URL+path, nil)
	req.Header.Set("Accept-Encoding", "identity")
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := c.c.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		c.e.t.Fatal(err)
	}
	return resp, string(b)
}

// Every page load fetched all files again.
func TestPageFilesAreKeptByTheBrowser(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	if resp, _ := c.file("/app.js"); resp.StatusCode != http.StatusFound || resp.Header.Get("ETag") != "" {
		t.Fatalf("without a login: %d %v", resp.StatusCode, resp.Header)
	}
	c.login("admin", adminPass)
	for path, ctype := range map[string]string{"/": "text/html", "/app.js": "text/javascript", "/app.css": "text/css", "/lang/zh.js": "text/javascript", "/logo.svg": "image/svg+xml", "/login.html": "text/html"} {
		name := strings.TrimPrefix(path, "/")
		if name == "" {
			name = "index.html"
		}
		want := asset(t, name)
		plain, body := c.file(path)
		if plain.StatusCode != 200 || body != want || !strings.HasPrefix(plain.Header.Get("Content-Type"), ctype) || plain.Header.Get("Cache-Control") != "no-cache" ||
			plain.Header.Get("Vary") != "Accept-Encoding" || plain.Header.Get("Content-Security-Policy") == "" {
			t.Fatalf("%s: %d, %d bytes, %v", path, plain.StatusCode, len(body), plain.Header)
		}
		packed, small := c.file(path, "Accept-Encoding", "gzip, br")
		zr, err := gzip.NewReader(strings.NewReader(small))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if b, err := io.ReadAll(zr); err != nil || string(b) != want || packed.Header.Get("Content-Encoding") != "gzip" {
			t.Fatalf("%s: %v %v", path, err, packed.Header)
		}
		if len(want) > 20000 && len(small)*2 > len(want) {
			t.Errorf("%s: %d of %d bytes", path, len(small), len(want))
		}
		if plain.Header.Get("ETag") == packed.Header.Get("ETag") {
			t.Errorf("%s: one tag for two forms", path)
		}
		again, body := c.file(path, "Accept-Encoding", "gzip", "If-None-Match", packed.Header.Get("ETag"))
		if again.StatusCode != http.StatusNotModified || body != "" {
			t.Errorf("%s: %d with %d bytes for an unchanged file", path, again.StatusCode, len(body))
		}
		if other, _ := c.file(path, "If-None-Match", `"of another version"`); other.StatusCode != 200 {
			t.Errorf("%s: %d after an upgrade", path, other.StatusCode)
		}
	}
	for path, code := range map[string]int{"/index.html": 301, "/nothing.js": 404, "/lang/": 200, "/lang/xx.js": 404} {
		if resp, _ := c.file(path); resp.StatusCode != code {
			t.Errorf("%s: %d, want %d", path, resp.StatusCode, code)
		}
	}
	if resp, _ := c.file("/api/v1/rules"); resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("data must never be kept: %v", resp.Header)
	}
}

// The login was checked only when the live view opened, so it went on after signing out, on a disabled account, for ever.
func TestLiveStreamEndsWithTheLogin(t *testing.T) {
	old := streamTick
	streamTick = 20 * time.Millisecond
	defer func() { streamTick = old }()
	for name, end := range map[string]func(*env, *client){
		"signed out": func(_ *env, c *client) { c.do("POST", "/api/v1/logout", "") },
		"disabled": func(e *env, _ *client) {
			if err := e.usr.Update("ops", "operator", true, ""); err != nil {
				t.Error(err)
			}
		},
		"deleted": func(e *env, _ *client) {
			if err := e.usr.Delete("ops"); err != nil {
				t.Error(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			if err := e.usr.Create("ops", "operator", "Night-Shift-2026x"); err != nil {
				t.Fatal(err)
			}
			c := e.client()
			c.login("ops", "Night-Shift-2026x")
			if code, _ := c.do("POST", "/api/v1/password", `{"old_password":"Night-Shift-2026x","new_password":"Night-Shift-2027x"}`); code != 200 {
				t.Fatalf("%d", code)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "GET", e.srv.URL+"/api/v1/stream", nil)
			resp, err := c.c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			sc := bufio.NewScanner(resp.Body)
			pings := 0
			for pings < 3 && sc.Scan() {
				if strings.Contains(sc.Text(), "ping") {
					pings++
				}
			}
			if pings < 3 {
				t.Fatalf("ended while signed in: %v", sc.Err())
			}
			end(e, c)
			for sc.Scan() {
			}
			if ctx.Err() != nil || sc.Err() != nil {
				t.Fatalf("still open: %v %v", ctx.Err(), sc.Err())
			}
		})
	}
}

// The page showed the built-in values although the environment had set others.
func TestDigestSettingsOfTheEnvironment(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	show := func(enabled bool, wait, interval float64) {
		t.Helper()
		_, got := c.do("GET", "/api/v1/notify/digest", "")
		if got["enabled"] != enabled || got["wait_sec"] != wait || got["interval_sec"] != interval {
			t.Fatalf("%v", got)
		}
	}
	show(true, 15, 60)
	e.s.DigestDefault = settings.DigestConfig{Enabled: false, WaitSec: 0, IntervalSec: 300}
	show(false, 0, 300)
	if code, _ := c.do("PUT", "/api/v1/notify/digest", `{"enabled":true,"wait_sec":30,"interval_sec":90}`); code != 200 {
		t.Fatalf("%d", code)
	}
	show(true, 30, 90)
}
