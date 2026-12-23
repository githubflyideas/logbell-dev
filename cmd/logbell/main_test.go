package main

import (
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/correlate"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/settings"
	"github.com/githubflyideas/logbell/internal/store"
	"github.com/githubflyideas/logbell/internal/syslog"
)

// Handling chain: logs are stored, and a rule hit emits an alert through fault correlation.
func TestHandlerChain(t *testing.T) {
	st, err := store.Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	eng := rules.NewEngine()
	if err := eng.Load(settings.DefaultRules()); err != nil {
		t.Fatal(err)
	}
	var alerts []rules.Alert
	smart := correlate.New(func(a rules.Alert) { alerts = append(alerts, a) })
	h := newHandler(st, nil, eng, smart)
	now := time.Now()
	h(syslog.Parse("<187>Dec  4 10:00:00 core1 %SYS-5-RESTART: System restarted", "10.0.0.1", now))
	h(syslog.Parse("<190>Dec  4 10:00:00 core1 nothing special", "10.0.0.1", now))
	smart.Tick(now.Add(time.Minute))
	if n := len(st.Recent("", 7, "", 10)); n != 2 {
		t.Fatalf("stored %d lines", n)
	}
	if len(alerts) == 0 || alerts[0].Host != "core1" {
		t.Fatalf("restart should alert: %+v", alerts)
	}
}

func TestHelpers(t *testing.T) {
	if firstNonEmpty("", "a", "b") != "a" || firstNonEmpty() != "" {
		t.Fatal("firstNonEmpty")
	}
	for in, want := range map[string]string{":8080": "https://localhost:8080", "10.0.0.1:443": "https://10.0.0.1:443"} {
		if got := webURL(in, true); got != want {
			t.Fatalf("%s → %s", in, got)
		}
	}
	if webURL(":80", false) != "http://localhost:80" {
		t.Fatal("http")
	}
	t.Setenv("LOGBELL_TEST_X", "v")
	if env("LOGBELL_TEST_X", "d") != "v" || env("LOGBELL_TEST_NONE", "d") != "d" {
		t.Fatal("env")
	}
}
