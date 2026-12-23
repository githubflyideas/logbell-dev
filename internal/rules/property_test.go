package rules

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

func pmsg(host, text string, at time.Time) syslog.Message {
	return syslog.Message{Received: at, Time: at, Host: host, Source: "10.0.0.1", Severity: 3, Message: text, Raw: text}
}

// Duration survives JSON for every value the UI can produce, and the short form re-parses to the same value.
func TestDurationRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	vals := []time.Duration{0, time.Second, 90 * time.Second, 5 * time.Minute, time.Hour, 90 * time.Minute, 36 * time.Hour}
	for i := 0; i < 500; i++ {
		vals = append(vals, time.Duration(rng.Intn(100000))*time.Second)
	}
	for _, v := range vals {
		b, err := json.Marshal(Duration(v))
		if err != nil {
			t.Fatal(err)
		}
		var back Duration
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatalf("%v → %s: %v", v, b, err)
		}
		if time.Duration(back) != v {
			t.Fatalf("%v → %s → %v", v, b, time.Duration(back))
		}
	}
}

func TestDurationRejectsGarbage(t *testing.T) {
	for _, in := range []string{`"5 minutes"`, `"abc"`, `"1d"`, `{}`, `[]`, `true`} {
		var d Duration
		if err := json.Unmarshal([]byte(in), &d); err == nil {
			t.Errorf("%s accepted as %v", in, time.Duration(d))
		}
	}
	var d Duration
	if err := json.Unmarshal([]byte(`30`), &d); err != nil || time.Duration(d) != 30*time.Second {
		t.Errorf("bare number means seconds: %v %v", d, err)
	}
}

// Invariant: for any stream, a rule with Count N and Cooldown C never alerts twice for one group inside C.
func TestCooldownNeverViolated(t *testing.T) {
	for seed := int64(1); seed <= 25; seed++ {
		rng := rand.New(rand.NewSource(seed))
		cooldown := time.Duration(1+rng.Intn(10)) * time.Minute
		e := NewEngine()
		if err := e.Load([]Rule{{Enabled: true, Name: "r", Match: "boom", Count: 1 + rng.Intn(3), Window: Duration(5 * time.Minute), Cooldown: Duration(cooldown)}}); err != nil {
			t.Fatal(err)
		}
		last := map[string]time.Time{}
		at := time.Unix(1_700_000_000, 0)
		for i := 0; i < 400; i++ {
			at = at.Add(time.Duration(rng.Intn(90)) * time.Second)
			host := fmt.Sprintf("h%d", rng.Intn(3))
			for _, a := range e.Process(pmsg(host, "boom happened", at)) {
				if prev, ok := last[a.Host]; ok && at.Sub(prev) < cooldown {
					t.Fatalf("seed %d: %s alerted twice %v apart (cooldown %v)", seed, a.Host, at.Sub(prev), cooldown)
				}
				last[a.Host] = at
			}
		}
	}
}

// Invariant: Count N means exactly N hits inside the window are needed; N-1 never alert.
func TestCountThresholdIsExact(t *testing.T) {
	for n := 1; n <= 6; n++ {
		e := NewEngine()
		e.Load([]Rule{{Enabled: true, Name: "r", Match: "x", Count: n, Window: Duration(time.Minute), Cooldown: Duration(time.Hour)}})
		at := time.Unix(1_700_000_000, 0)
		var fired int
		for i := 1; i <= n; i++ {
			got := len(e.Process(pmsg("h", "x", at.Add(time.Duration(i)*time.Second))))
			if i < n && got != 0 {
				t.Fatalf("n=%d fired early at hit %d", n, i)
			}
			fired += got
		}
		if fired != 1 {
			t.Fatalf("n=%d: want exactly one alert after %d hits, got %d", n, n, fired)
		}
	}
}

// Hits that fall out of the window are forgotten: a slow drip never alerts.
func TestSlowDripNeverAlerts(t *testing.T) {
	e := NewEngine()
	e.Load([]Rule{{Enabled: true, Name: "r", Match: "x", Count: 3, Window: Duration(time.Minute), Cooldown: Duration(time.Minute)}})
	at := time.Unix(1_700_000_000, 0)
	for i := 0; i < 200; i++ {
		at = at.Add(45 * time.Second) // 2 hits per 90s, never 3 in 60s
		if a := e.Process(pmsg("h", "x", at)); len(a) != 0 {
			t.Fatalf("drip alerted at %d: %+v", i, a)
		}
	}
}

// Reloading with the same rule name keeps counting state; removing it drops the state.
func TestReloadKeepsStateByName(t *testing.T) {
	e := NewEngine()
	r := Rule{Enabled: true, Name: "keep", Match: "x", Count: 3, Window: Duration(time.Hour), Cooldown: Duration(time.Hour)}
	e.Load([]Rule{r})
	at := time.Unix(1_700_000_000, 0)
	e.Process(pmsg("h", "x", at))
	e.Process(pmsg("h", "x", at.Add(time.Second)))
	e.Load([]Rule{r}) // an unrelated edit elsewhere re-saves the rule set
	if a := e.Process(pmsg("h", "x", at.Add(2*time.Second))); len(a) != 1 {
		t.Fatalf("counting was reset by a reload: %v", a)
	}
	e.Load(nil)
	e.Load([]Rule{r})
	if a := e.Process(pmsg("h", "x", at.Add(3*time.Second))); len(a) != 0 {
		t.Fatalf("state survived removal: %v", a)
	}
}

func TestInvalidReloadKeepsOldRules(t *testing.T) {
	e := NewEngine()
	e.Load([]Rule{{Enabled: true, Name: "ok", Match: "x"}})
	if err := e.Load([]Rule{{Enabled: true, Name: "bad", Match: "("}}); err == nil {
		t.Fatal("bad regexp accepted")
	}
	if a := e.Process(pmsg("h", "x", time.Now())); len(a) != 1 || a[0].Rule != "ok" {
		t.Fatalf("old rules lost after failed reload: %v", a)
	}
}

// Test (the "try it" button) must not change engine state or consume cooldown.
func TestTryItHasNoSideEffects(t *testing.T) {
	rs := []Rule{{Enabled: true, Name: "r", Match: "x", Count: 1, Cooldown: Duration(time.Hour)}}
	e := NewEngine()
	e.Load(rs)
	for i := 0; i < 5; i++ {
		names, err := Test(rs, pmsg("h", "x", time.Now()))
		if err != nil || len(names) != 1 {
			t.Fatalf("%v %v", names, err)
		}
	}
	if a := e.Process(pmsg("h", "x", time.Now())); len(a) != 1 {
		t.Fatalf("Test() consumed the alert: %v", a)
	}
}

func FuzzValidateNeverPanics(f *testing.F) {
	for _, s := range []string{"", "(", "a|b", "(?i)x", "[", `\`, "a{2,1}", "(?P<n>x)", "x*+"} {
		f.Add(s, s)
	}
	f.Fuzz(func(t *testing.T, match, exclude string) {
		rs := []Rule{{Enabled: true, Name: "f", Match: match, Exclude: exclude}}
		if Validate(rs) == nil {
			NewEngine().Process(pmsg("h", match+exclude, time.Now()))
		}
	})
}
