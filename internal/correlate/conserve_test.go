package correlate

import (
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

func netAlert(host, addr string, ev string, at time.Time, n int) rules.Alert {
	return rules.Alert{Time: at, Rule: ev, Key: fmt.Sprintf("%s#%d", host, n), Host: host, Addr: addr, Events: []string{ev},
		Level: "error", Message: fmt.Sprintf("%s %s %d", host, ev, n), Source: "syslog"}
}

// Whatever the arrival pattern, no alert may be swallowed or held: everything submitted
// is emitted exactly once, immediately (incident marks are only flags).
func TestNoAlertIsLostOrDuplicated(t *testing.T) {
	events := []string{"port_down", "bgp_down", "ospf_down", "port_up", "login_fail", "reboot"}
	for seed := int64(1); seed <= 40; seed++ {
		rng := rand.New(rand.NewSource(seed))
		var got []rules.Alert
		c := New(func(a rules.Alert) { got = append(got, a) })
		now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
		c.now = func() time.Time { return now }
		submitted := map[string]int{}
		for i := 0; i < 300; i++ {
			now = now.Add(time.Duration(rng.Intn(8)) * time.Second)
			a := netAlert(fmt.Sprintf("sw%d", rng.Intn(4)), fmt.Sprintf("10.0.0.%d", 1+rng.Intn(4)), events[rng.Intn(len(events))], now, i)
			submitted[a.Key]++
			c.Submit(a)
			if rng.Intn(5) == 0 {
				c.Tick(now)
			}
		}
		now = now.Add(time.Hour)
		c.Tick(now)
		c.Tick(now.Add(time.Hour))
		seen := map[string]int{}
		for _, a := range got {
			if a.Source == "smart" {
				continue // recognition alerts are additional, not copies
			}
			seen[a.Key]++
		}
		for k, want := range submitted {
			if seen[k] != want {
				t.Fatalf("seed %d: alert %s submitted %d× but emitted %d×", seed, k, want, seen[k])
			}
		}
	}
}

// Alerts that are not network events (security, application) go straight out too.
func TestNonNetworkAlertsAreImmediate(t *testing.T) {
	var got []rules.Alert
	c := New(func(a rules.Alert) { got = append(got, a) })
	c.Submit(rules.Alert{Time: time.Now(), Rule: "disk", Host: "db1", Addr: "10.0.1.1", Events: []string{"disk_full"}, Source: "syslog"})
	if len(got) != 1 {
		t.Fatalf("non-network alert was not emitted at once: %d emitted", len(got))
	}
}

func TestNatLessIsAStrictWeakOrder(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	alpha := []string{"Gi", "Te", "eth", "1", "2", "10", "0", "/", "-", "x"}
	gen := func() string {
		n := 1 + rng.Intn(7)
		s := ""
		for i := 0; i < n; i++ {
			s += alpha[rng.Intn(len(alpha))]
		}
		return s
	}
	for i := 0; i < 4000; i++ {
		a, b, c := gen(), gen(), gen()
		if natLess(a, a) {
			t.Fatalf("irreflexive: %q < %q", a, a)
		}
		if natLess(a, b) && natLess(b, a) {
			t.Fatalf("asymmetric: %q %q", a, b)
		}
		if natLess(a, b) && natLess(b, c) && !natLess(a, c) {
			t.Fatalf("transitive: %q < %q < %q but not %q < %q", a, b, c, a, c)
		}
	}
}
