package web

import (
	"fmt"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

func TestBacktestEndpoint(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	now := time.Now()
	for i := 0; i < 3; i++ {
		e.st.Add(syslog.Parse(
			fmt.Sprintf("<187>%s sw1 %%LINK-3-UPDOWN: Interface Gi0/1, changed state to down",
				now.Format("Jan _2 15:04:05")), "10.0.0.1", now.Add(-time.Duration(3-i)*time.Minute)))
	}
	e.st.Flush()
	rulesBefore := len(e.cfg.Get().Rules)
	alertsBefore := len(e.st.Alerts())

	body := `{"hours":24,"rules":[{"name":"Port","events":["port_down"],"count":3,"window":"5m","cooldown":"10m"}]}`
	code, m := c.do("POST", "/api/v1/rules/backtest", body)
	if code != 200 {
		t.Fatalf("backtest: %d %v", code, m)
	}
	if m["scanned"] != float64(3) || m["truncated"] != false {
		t.Errorf("scanned/truncated: %v", m)
	}
	results, _ := m["results"].([]any)
	if len(results) != 1 {
		t.Fatalf("results: %v", m)
	}
	r0, _ := results[0].(map[string]any)
	if r0["matched"] != float64(3) || r0["alerts"] != float64(1) {
		t.Errorf("matched/alerts: %v", r0)
	}
	if r0["first_fire"] == nil || len(r0["samples"].([]any)) != 3 {
		t.Errorf("first_fire/samples: %v", r0)
	}
	// Live state is unaffected: rules are unchanged and no real alerts are produced
	if len(e.cfg.Get().Rules) != rulesBefore || len(e.st.Alerts()) != alertsBefore {
		t.Error("backtest must not touch live rules or alerts")
	}

	// Invalid hours returns the recommended values
	code, m = c.do("POST", "/api/v1/rules/backtest", `{"hours":5,"rules":[]}`)
	if code != 400 {
		t.Errorf("bad hours: %d %v", code, m)
	}
	// Without rules, backtest the current rule set
	code, m = c.do("POST", "/api/v1/rules/backtest", `{"hours":1}`)
	if code != 200 || m["results"] == nil {
		t.Errorf("default rules backtest: %d %v", code, m)
	}
}
