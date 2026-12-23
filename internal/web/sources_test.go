package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

func TestSourcesEndpoint(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	now := time.Now()
	for i := 0; i < 25; i++ {
		e.st.Add(syslog.Parse(
			fmt.Sprintf("<187>%%LINK-3-UPDOWN: Interface Gi0/1, changed state to up"),
			"10.0.0.7", now.Add(-time.Duration(50-i*2)*time.Minute)))
		// When Parse has no hostname, host is empty; sources aggregate by IP
		_ = i
	}
	e.st.Flush()

	req, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/sources", nil)
	resp, err := c.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sources status: %d", resp.StatusCode)
	}
	var srcs []struct {
		Source       string `json:"source"`
		Count24h     int64  `json:"count_24h"`
		EffectiveMin int    `json:"effective_min"`
		Silent       bool   `json:"silent"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&srcs); err != nil || len(srcs) != 1 {
		t.Fatalf("sources shape: %v %+v", err, srcs)
	}
	// off by default: no automatic threshold, however regular the source is
	if srcs[0].Source != "10.0.0.7" || srcs[0].Count24h != 25 || srcs[0].EffectiveMin != 0 || srcs[0].Silent {
		t.Errorf("source info: %+v", srcs[0])
	}
	// Opt in with a fixed threshold
	code, _ := c.do("PUT", "/api/v1/sources", `{"source":"10.0.0.7","threshold_min":30}`)
	if code != 200 {
		t.Fatalf("put threshold: %d", code)
	}
	if got := e.st.Sources(time.Now()); len(got) != 1 || got[0].EffectiveMin != 30 {
		t.Errorf("opted-in threshold: %+v", got)
	}
	// Back to off
	code, _ = c.do("PUT", "/api/v1/sources", `{"source":"10.0.0.7","threshold_min":0}`)
	if code != 200 {
		t.Fatalf("put threshold off: %d", code)
	}
	if got := e.st.Sources(time.Now()); len(got) != 1 || got[0].EffectiveMin != 0 {
		t.Errorf("disabled threshold: %+v", got)
	}
	// An invalid threshold returns the recommended range
	code, m := c.do("PUT", "/api/v1/sources", `{"source":"10.0.0.7","threshold_min":-5}`)
	if code != 400 || m["error"] == nil {
		t.Errorf("bad threshold: %d %v", code, m)
	}
	// Cannot change when logged out
	anon := e.client()
	if code, _ := anon.do("PUT", "/api/v1/sources", `{"source":"10.0.0.7","threshold_min":0}`); code != http.StatusUnauthorized {
		t.Errorf("anon put: %d", code)
	}
}
