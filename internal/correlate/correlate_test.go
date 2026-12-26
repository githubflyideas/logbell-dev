package correlate

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

type rig struct {
	c    *Correlator
	t0   time.Time
	now  time.Time
	sent []rules.Alert // every emitted alert notifies; Merged is only a grouping mark
	all  []rules.Alert
}

func newRig() *rig {
	r := &rig{t0: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)}
	r.now = r.t0
	r.c = New(func(a rules.Alert) {
		r.all = append(r.all, a)
		r.sent = append(r.sent, a)
	})
	r.c.now = func() time.Time { return r.now }
	return r
}

// log simulates the main flow: parse -> Observe -> simplified rules (one alert per log line with a network event) -> Submit
func (r *rig) log(line string) {
	m := syslog.Parse(line, "10.0.0.1", r.now)
	r.c.Observe(&m)
	if len(m.Events) > 0 {
		r.c.Submit(rules.Alert{Time: r.now, Rule: m.Events[0], Host: m.Host, Addr: m.Source, Events: m.Events, Message: m.Message, Msg: &m})
	}
}

func (r *rig) wait(d time.Duration) {
	end := r.now.Add(d)
	for r.now.Before(end) {
		r.now = r.now.Add(time.Second)
		r.c.Tick(r.now)
	}
}

func (r *rig) rules() []string {
	var s []string
	for _, a := range r.sent {
		if a.Source != "smart" && strings.HasPrefix(a.Rule, "login") {
			continue
		}
		s = append(s, a.Rule)
	}
	return s
}

// No fault merging: 48 ports down send 48 port alerts plus one board-failure
// recognition alert, all immediately, and no summary at the end.
func TestBoardFailure(t *testing.T) {
	r := newRig()
	for i := 1; i <= 48; i++ {
		r.log(fmt.Sprintf("<187>Dec  4 10:00:00 sw1 %%%%01IFNET/4/LINK_STATE(l)[1]:The line protocol IP on the interface GigabitEthernet2/0/%d has entered the DOWN state.", i))
	}
	if len(r.sent) != 49 {
		t.Fatalf("48 ports down should send 48 port alerts + 1 board alert at once, got %d: %v", len(r.sent), r.rules())
	}
	var board *rules.Alert
	ports := 0
	for i := range r.sent {
		if r.sent[i].Rule == "board fault" {
			board = &r.sent[i]
		} else {
			ports++
		}
	}
	if ports != 48 || board == nil || !strings.Contains(board.Text, "slot GigabitEthernet2/0") || board.Count != boardMin {
		t.Fatalf("board alert should name the slot at the detection threshold: %+v", board)
	}
	r.wait(11 * time.Minute)
	if len(r.sent) != 49 {
		t.Fatalf("incident end must not send a summary: %v", r.rules())
	}
}

func TestFewPortsNotBoard(t *testing.T) {
	r := newRig()
	for i := 1; i <= 3; i++ {
		r.log(fmt.Sprintf("<187>Dec  4 10:00:00 sw1 %%LINK-3-UPDOWN: Interface GigabitEthernet1/0/%d, changed state to down", i))
	}
	if len(r.sent) != 3 {
		t.Fatalf("a few ports down should each be pushed at once, no hold: %v", r.rules())
	}
}

// After a reboot, related alerts are marked with the incident title for
// grouping, but every one still sends.
func TestRebootMarksPortsButEachSends(t *testing.T) {
	r := newRig()
	r.log("<187>Dec  4 10:00:00 sw1 %SYS-5-RESTART: System restarted")
	for i := 1; i <= 5; i++ {
		r.log(fmt.Sprintf("<187>Dec  4 10:00:00 sw1 %%LINK-3-UPDOWN: Interface GigabitEthernet1/0/%d, changed state to down", i))
	}
	r.log("<187>Dec  4 10:00:00 sw1 %BGP-5-ADJCHANGE: neighbor 10.1.1.1 Down Interface flap")
	if got := r.rules(); len(got) != 7 {
		t.Fatalf("reboot + 5 ports + neighbour should each send at once: %v", got)
	}
	marked := 0
	for _, a := range r.sent {
		if strings.Contains(a.Merged, "sw1 restart") {
			marked++
		}
	}
	if marked != 6 {
		t.Fatalf("the 6 related alerts should carry the incident mark: %+v", r.sent)
	}
}

// Two hits, two notifications — also inside an incident, also identical.
func TestTwoHitsTwoNotifications(t *testing.T) {
	r := newRig()
	line := "<187>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down"
	r.log(line)
	r.log(line)
	if len(r.sent) != 2 {
		t.Fatalf("two identical hits should send twice at once: %v", r.rules())
	}
	r.log("<187>Dec  4 10:00:00 sw1 %SYS-5-RESTART: System restarted")
	r.log(line)
	r.log(line)
	if len(r.sent) != 5 {
		t.Fatalf("hits inside an incident should still each send: %v", r.rules())
	}
}

func TestPortAndNeighborDownBothSend(t *testing.T) {
	r := newRig()
	r.log("<187>Dec  4 10:00:00 sw1 %LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down")
	r.wait(2 * time.Second)
	r.log("<187>Dec  4 10:00:02 sw1 %BGP-5-ADJCHANGE: neighbor 10.1.1.1 Down Interface flap")
	if len(r.sent) != 2 || r.sent[0].Rule != "port_down" || r.sent[1].Rule != "bgp_down" {
		t.Fatalf("port and neighbour down should each send, not merge into one: %+v", r.sent)
	}
}

func TestRelayHostsSeparated(t *testing.T) {
	r := newRig()
	for i := 1; i <= 10; i++ {
		r.log(fmt.Sprintf("<187>Dec  4 10:00:00 sw1 %%LINK-3-UPDOWN: Interface GigabitEthernet3/0/%d, changed state to down", i))
	}
	r.log("<187>Dec  4 10:00:00 sw2 %LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down")
	// sw1: 10 port alerts + 1 board recognition; sw2: 1 port alert, unmarked
	if got := r.rules(); len(got) != 12 {
		t.Fatalf("every hit sends: %v", got)
	}
	last := r.sent[len(r.sent)-1]
	if last.Host != "sw2" || last.Merged != "" {
		t.Fatalf("a different host behind one source IP must not be marked with sw1's incident: %+v", last)
	}
}

// A line may name no device. Its address stands for it then, without the separator the key is built with.
func TestADeviceWithoutANameIsCalledByItsAddress(t *testing.T) {
	r := newRig()
	for i := 1; i <= boardMin; i++ {
		r.log(fmt.Sprintf("<187>%d: %%LINK-3-UPDOWN: Interface GigabitEthernet2/0/%d, changed state to down", i, i))
	}
	for _, a := range r.sent {
		if a.Rule != "board fault" {
			continue
		}
		if a.Addr == "" || a.Key != a.Addr || a.Host != a.Addr || strings.Contains(a.Text, "|") {
			t.Fatalf("the device is called %q, key %q, text %q; want its address %q", a.Host, a.Key, a.Text, a.Addr)
		}
		return
	}
	t.Fatalf("no board alert: %v", r.rules())
}
