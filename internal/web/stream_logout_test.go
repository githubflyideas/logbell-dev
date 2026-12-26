package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/audit"
	"github.com/githubflyideas/logbell/internal/auth"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/settings"
	"github.com/githubflyideas/logbell/internal/store"
	"github.com/githubflyideas/logbell/internal/syslog"
)

func TestStreamStopsImmediatelyOnSessionEnd(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir, 7)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	set, err := settings.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	au, err := auth.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := au.Bootstrap("admin", "LogbellQA2026!"); err != nil {
		t.Fatal(err)
	}
	if err := au.Create("view1", auth.Viewer, "LogbellInit2028!"); err != nil {
		t.Fatal(err)
	}
	if err := au.ChangePassword("view1", "LogbellInit2028!", "LogbellQA2028!"); err != nil {
		t.Fatal(err)
	}
	aud, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { aud.Close() })
	eng := rules.NewEngine()
	_ = eng.Load(set.Get().Rules)

	srv := &Server{
		Store: st, Engine: eng, Settings: set, Ctx: context.Background(),
		Auth: au, Audit: aud, AuditOK: true, Version: "3.8.0",
	}
	h := srv.Handler()

	runCase := func(name, pass string, remember bool, end func(tok string)) {
		t.Run(name, func(t *testing.T) {
			tok, _, err := au.LoginWithRemember("view1", pass, "127.0.0.1", remember)
			if err != nil {
				t.Fatalf("login: %v", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req := httptest.NewRequest("GET", "/api/v1/stream", nil).WithContext(ctx)
			req.AddCookie(&http.Cookie{Name: cookieName, Value: tok})
			rec := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				h.ServeHTTP(rec, req)
			}()

			// Wait for stream to subscribe, verify live delivery works before session ends.
			time.Sleep(50 * time.Millisecond)
			srv.Store.Add(syslog.Message{Time: time.Now(), Source: "10.0.0.1", Host: "sw1", Raw: "BEFORE_END_" + name})
			time.Sleep(50 * time.Millisecond)

			// End the session without cancelling ctx and without waiting for 20s streamTick.
			end(tok)
			select {
			case <-done:
			case <-time.After(1 * time.Second):
				cancel()
				<-done
				t.Fatalf("SSE stream did not close immediately after %s", name)
			}

			// Emit a post-end log and confirm it was never written to the closed stream.
			srv.Store.Add(syslog.Message{Time: time.Now(), Source: "10.0.0.1", Host: "sw1", Raw: "AFTER_END_" + name})
			body := rec.Body.String()
			if !strings.Contains(body, "BEFORE_END_"+name) {
				t.Fatalf("expected live log before %s, got %q", name, body)
			}
			if strings.Contains(body, "AFTER_END_"+name) {
				t.Fatalf("stream leaked log after %s", name)
			}
		})
	}

	runCase("logout", "LogbellQA2028!", false, func(tok string) {
		au.Logout(tok)
	})
	runCase("disable_user", "LogbellQA2028!", false, func(string) {
		if err := au.Update("view1", auth.Viewer, true, ""); err != nil {
			t.Fatalf("disable user: %v", err)
		}
		if err := au.Update("view1", auth.Viewer, false, ""); err != nil {
			t.Fatalf("re-enable user: %v", err)
		}
	})
	runCase("password_change_remembered", "LogbellQA2028!", true, func(string) {
		if err := au.ChangePassword("view1", "LogbellQA2028!", "LogbellQA2029!"); err != nil {
			t.Fatalf("change password: %v", err)
		}
	})
	runCase("import_restore", "LogbellQA2029!", false, func(string) {
		if err := au.Import(au.Export()); err != nil {
			t.Fatalf("import users: %v", err)
		}
	})
}
