package web

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/notify"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

func (e *env) portsDown(n int, every time.Duration) {
	now := time.Now()
	for i := n; i > 0; i-- {
		at := now.Add(-time.Duration(i) * every)
		e.st.Add(syslog.Parse(fmt.Sprintf("<187>%s sw1 %%LINK-3-UPDOWN: Interface Gi0/1, changed state to down", at.Format("Jan _2 15:04:05")), "10.0.0.1", at))
	}
	e.st.Flush()
}

func (e *env) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

func TestPreviewCountsAndSuggestsACalmerRule(t *testing.T) {
	e := newEnv(t)
	e.must(e.cfg.SetRules(nil))
	c := e.client()
	c.login("admin", adminPass)
	e.portsDown(60, time.Minute+time.Second)

	ask := func(rule string) map[string]any {
		t.Helper()
		code, m := c.do("POST", "/api/v1/rules/preview", `{"rule":`+rule+`}`)
		if code != 200 {
			t.Fatalf("%s: %d %v", rule, code, m)
		}
		return m
	}
	m := ask(`{"events":["port_down"]}`)
	if m["hours"] != 24.0 || m["partial"] != false || m["matched"] != 60.0 || m["alerts"] != 60.0 || m["often"] != true {
		t.Errorf("a rule without a cooldown: %v", m)
	}
	if n := len(m["samples"].([]any)); n == 0 || n > 10 {
		t.Errorf("%d examples", n)
	}
	calmer, _ := m["calmer"].(map[string]any)
	if calmer == nil || calmer["cooldown"] != "30m" || calmer["alerts"].(float64) > 3 {
		t.Errorf("a cooldown should be suggested: %v", m["calmer"])
	}
	m = ask(`{"events":["port_down"],"cooldown":"30m"}`)
	if m["matched"] != 60.0 || m["alerts"].(float64) > 3 || m["often"] != false || m["calmer"] != nil {
		t.Errorf("the calmer rule: %v", m)
	}
	if m = ask(`{"events":["bgp_down"]}`); m["matched"] != 0.0 || m["alerts"] != 0.0 || len(m["samples"].([]any)) != 0 {
		t.Errorf("a fault that did not happen: %v", m)
	}
	if n := len(e.cfg.Get().Rules) + len(e.st.Alerts()); n != 0 {
		t.Errorf("a preview must not leave rules or alerts behind: %d", n)
	}
}

func TestPreviewFindsTheRuleThatAlreadyExists(t *testing.T) {
	e := newEnv(t)
	e.must(e.cfg.SetRules([]rules.Rule{{Enabled: true, Name: "All ports", Severity: "warning", Events: []string{"port_down"}, Count: 1},
		{Name: "Ports, off", Severity: "warning", Events: []string{"port_down"}, Count: 1},
		{Enabled: true, Name: "Only sw9", Severity: "warning", Events: []string{"port_down"}, Hosts: []string{"sw9"}, Count: 1}}))
	c := e.client()
	c.login("admin", adminPass)
	covered := func(body string) string {
		t.Helper()
		code, m := c.do("POST", "/api/v1/rules/preview", body)
		if code != 200 {
			t.Fatalf("%s: %d %v", body, code, m)
		}
		var names []string
		list, _ := m["covered_by"].([]any)
		for _, x := range list {
			x := x.(map[string]any)
			names = append(names, fmt.Sprint(x["name"], "=", x["enabled"]))
		}
		return strings.Join(names, " ")
	}
	for body, want := range map[string]string{
		`{"rule":{"events":["port_down"]}}`:                         "All ports=true Ports, off=false",
		`{"rule":{"events":["port_down"]},"editing":"All ports"}`:   "Ports, off=false",
		`{"rule":{"events":["port_down"],"hosts":["sw9"]}}`:         "All ports=true Ports, off=false Only sw9=true",
		`{"rule":{"events":["port_down","bgp_down"]}}`:              "",
		`{"rule":{"events":["bgp_down"]},"editing":"no such rule"}`: "",
	} {
		if got := covered(body); got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
}

func TestPreviewSaysWhenNobodyWouldHear(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	for _, x := range []struct {
		targets []notify.Target
		want    bool
	}{{nil, true}, {[]notify.Target{{Name: "a", Type: "webhook", URL: "http://192.0.2.1/"}}, true},
		{[]notify.Target{{Name: "a", Type: "webhook", URL: "http://192.0.2.1/"}, {Name: "b", Type: "webhook", URL: "http://192.0.2.1/", Enabled: true}}, false}} {
		e.must(e.cfg.SetNotify(x.targets))
		if code, m := c.do("POST", "/api/v1/rules/preview", `{"rule":{"events":["port_down"]}}`); code != 200 || m["no_channel"] != x.want {
			t.Errorf("%d channels: %d %v, want %v", len(x.targets), code, m["no_channel"], x.want)
		}
	}
}

// The page asks after every change; the audit log is for changes that were made.
func TestPreviewIsNotAudited(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	entries := func() string { _, body := c.rawGet("/api/v1/audit?limit=100"); return body }
	c.do("POST", "/api/v1/rules/preview", `{"rule":{"events":["port_down"]}}`)
	c.do("POST", "/api/v1/rules/summary", `{"events":["port_down"]}`)
	if body := entries(); strings.Contains(body, "/rules/") || strings.Contains(body, "rule") {
		t.Errorf("questions are in the audit log: %s", body)
	}
	c.do("PUT", "/api/v1/rules", `[]`)
	if body := entries(); !strings.Contains(body, "change log rules") {
		t.Errorf("a changed rule list must be in the audit log: %s", body)
	}
	if code, m := c.do("POST", "/api/v1/rules/preview", `{"rule":{"match":"("}}`); code != 400 {
		t.Errorf("a broken expression: %d %v", code, m)
	}
}
