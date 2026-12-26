package correlate

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

func TestNatLess(t *testing.T) {
	in := []string{"Gi2/0/10", "Gi2/0/2", "Gi10/0/1", "Gi2/0/1", "Te1/0/1", "Gi2/0/02", "Gi2/0", "Gi2/0/1/1", "eth9", "eth10", "eth1"}
	sortPorts(in)
	want := []string{"Gi2/0", "Gi2/0/1", "Gi2/0/1/1", "Gi2/0/2", "Gi2/0/02", "Gi2/0/10", "Gi10/0/1", "Te1/0/1", "eth1", "eth9", "eth10"}
	// "2" and "02" compare equal numerically, so either order is acceptable between them
	if strings.Join(in[:3], ",") != strings.Join(want[:3], ",") || in[5] != "Gi2/0/10" || in[len(in)-1] != "eth10" || in[len(in)-3] != "eth1" {
		t.Fatalf("order: %v", in)
	}
	for _, p := range [][2]string{{"a", "a"}, {"", ""}, {"a1", "a1"}} {
		if natLess(p[0], p[1]) {
			t.Errorf("natLess(%q,%q) must be false for equal strings", p[0], p[1])
		}
	}
	// the comparison is a strict weak order: never both a<b and b<a
	vals := []string{"", "a", "a1", "a01", "a10", "b", "1", "01", "10", "Gi1/0/1", "Gi1/0/11", "Gi1/0/2"}
	for _, a := range vals {
		for _, b := range vals {
			if natLess(a, b) && natLess(b, a) {
				t.Errorf("natLess is not antisymmetric for %q, %q", a, b)
			}
		}
	}
}

func TestIsNetwork(t *testing.T) {
	if isNetwork(&rules.Alert{Source: "traffic"}) {
		t.Error("removed traffic source is not a network alert")
	}
	if !isNetwork(&rules.Alert{Events: []string{"x", "port_down"}}) {
		t.Error("port_down is a network event")
	}
	if isNetwork(&rules.Alert{Events: []string{"login_fail"}}) || isNetwork(&rules.Alert{}) {
		t.Error("login failures are not network events")
	}
}

func TestNonNetworkAlertsAreNotHeld(t *testing.T) {
	r := newRig()
	r.c.Submit(rules.Alert{Rule: "auth", Events: []string{"login_fail"}, Host: "sw1", Addr: "10.0.0.1"})
	if len(r.sent) != 1 {
		t.Fatal("non-network alerts go straight out")
	}
}

func TestOpenExtendsOnlyForward(t *testing.T) {
	c := New(func(rules.Alert) {})
	d := c.dev("k|", "n")
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	c.open(d, now, "t", 10*time.Minute)
	until := d.inc.until
	c.open(d, now, "t2", 5*time.Minute) // shorter: ignored
	if !d.inc.until.Equal(until) || d.inc.title != "t" {
		t.Fatal("a later, shorter request must not shorten the window or replace the title")
	}
	c.open(d, now.Add(5*time.Minute), "t3", 10*time.Minute) // extends
	if !d.inc.until.Equal(now.Add(15 * time.Minute)) {
		t.Fatalf("not extended: %v", d.inc.until)
	}
	c.open(d, now, "t4", 0) // an open-ended request (device unreachable) turns a timed incident into one that lasts until recovery
	if !d.inc.until.IsZero() {
		t.Fatal("an unreachable device keeps its incident open until it recovers")
	}
	c.open(d, now, "t5", time.Minute) // and a timed request can no longer shorten it
	if !d.inc.until.IsZero() {
		t.Fatal("an open-ended incident must stay open-ended")
	}
	d2 := c.dev("k2|", "")
	if d2.name != "k2" {
		t.Errorf("a device without a name is shown by its address, not by the key: %q", d2.name)
	}
	if c.dev("k2|", "named"); d2.name != "named" {
		t.Error("a later name replaces the placeholder")
	}
}

func TestBoardFailureCountsPerSlot(t *testing.T) {
	r := newRig()
	for i := 1; i <= 7; i++ {
		r.log(fmt.Sprintf("<189>Dec  4 10:00:00 sw1 %%LINK-3-UPDOWN: Interface GigabitEthernet2/0/%d, changed state to down", i))
		r.now = r.now.Add(time.Second)
	}
	for _, a := range r.sent {
		if a.Rule == "board fault" {
			t.Fatal("seven ports on the fixed eight-port threshold is not a board failure")
		}
	}
	for i := 8; i <= 10; i++ {
		r.log(fmt.Sprintf("<189>Dec  4 10:00:00 sw1 %%LINK-3-UPDOWN: Interface GigabitEthernet2/0/%d, changed state to down", i))
		r.now = r.now.Add(time.Second)
	}
	var board *rules.Alert
	for i := range r.sent {
		if r.sent[i].Rule == "board fault" {
			board = &r.sent[i]
		}
	}
	if board == nil || board.Count < boardMin || !sort.SliceIsSorted(board.Details, func(i, j int) bool { return natLess(board.Details[i], board.Details[j]) }) {
		t.Fatalf("board alert: %+v", board)
	}
}

func TestConcurrentUse(t *testing.T) {
	var mu = make(chan struct{}, 1)
	n := 0
	c := New(func(rules.Alert) { mu <- struct{}{}; n++; <-mu })
	done := make(chan struct{})
	for g := 0; g < 4; g++ {
		go func(g int) {
			defer func() { done <- struct{}{} }()
			for i := 0; i < 200; i++ {
				m := syslog.Parse(fmt.Sprintf("<189>Dec  4 10:00:00 sw%d %%LINK-3-UPDOWN: Interface Gi0/%d, changed state to down", g, i%48), fmt.Sprintf("10.0.0.%d", g), time.Now())
				c.Observe(&m)
				c.Submit(rules.Alert{Host: m.Host, Addr: m.Source, Events: m.Events, Msg: &m})
				if i%50 == 0 {
					c.Tick(time.Now().Add(time.Minute))
				}
			}
		}(g)
	}
	for g := 0; g < 4; g++ {
		<-done
	}
	c.Tick(time.Now().Add(time.Hour))
	if n == 0 {
		t.Fatal("nothing was emitted")
	}
}
