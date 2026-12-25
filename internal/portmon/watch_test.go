package portmon

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

// labSwitch is a real SNMP agent on the loopback interface whose ports can be renumbered.
type labSwitch struct {
	pc net.PacketConn

	mu        sync.Mutex
	names     map[int]string
	oper      map[int]int
	octets    map[int]uint64
	uptime    uint64
	silent    bool
	uncounted bool // no traffic counters in the answers
	asked     int  // requests that arrived
}

func newLabSwitch(t *testing.T, names ...string) *labSwitch {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &labSwitch{pc: pc, uptime: 1000, names: map[int]string{}, oper: map[int]int{}, octets: map[int]uint64{}}
	for i, n := range names {
		s.names[i+1], s.oper[i+1] = n, 1
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.serve()
	}()
	t.Cleanup(func() { _ = pc.Close(); <-done })
	return s
}

func (s *labSwitch) set(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

// serve answers with the fake agent of the large-switch tests, filled from the current state.
func (s *labSwitch) serve() {
	buf := make([]byte, 65536)
	for {
		n, from, err := s.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		s.mu.Lock()
		s.asked++
		a := newBigAgent(0)
		add := func(oid string, tag byte, text string, u uint64) {
			v := mockVar{oid: oid, tag: tag, sVal: text, uVal: u}
			a.vars = append(a.vars, v)
			a.values[oid] = v
		}
		add(oidSysUpTime, tagTimeTicks, "", s.uptime)
		for _, col := range []string{oidIfDescr, oidIfOperStatus, oidIfName, oidIfHCInOctets, oidIfHCOutOctets, oidIfHighSpeed} {
			for i := range 20 {
				name, ok := s.names[i]
				if !ok {
					continue
				}
				oid := fmt.Sprintf("%s.%d", col, i)
				switch col {
				case oidIfDescr:
					add(oid, tagOctetString, "long "+name, 0)
				case oidIfName:
					add(oid, tagOctetString, name, 0)
				case oidIfOperStatus:
					if s.oper[i] == 0 {
						continue // the device leaves the value out
					}
					add(oid, tagInteger, "", uint64(s.oper[i]))
				case oidIfHighSpeed:
					add(oid, tagGauge32, "", 1000)
				default:
					if s.uncounted {
						continue
					}
					add(oid, tagCounter64, "", s.octets[i])
				}
			}
		}
		silent := s.silent
		s.mu.Unlock()
		a.last = append([]byte{}, buf[:n]...)
		out := make([]byte, 65536)
		if n, _, err := a.ReadFrom(out); err == nil && !silent {
			_, _ = s.pc.WriteTo(out[:n], from)
		}
	}
}

// watchLab is a monitor of one lab switch.
type watchLab struct {
	*Monitor
	t      *testing.T
	sw     *labSwitch
	now    time.Time
	alerts []rules.Alert
	ended  []Ref
	errs   []error
}

func newWatchLab(t *testing.T, sw *labSwitch, ports ...PortRule) *watchLab {
	l := &watchLab{Monitor: New(filepath.Join(t.TempDir(), "portmon.json")), t: t, sw: sw, now: time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)}
	l.timeout = 200 * time.Millisecond
	l.OnAlert = func(a rules.Alert) { l.alerts = append(l.alerts, a) }
	l.OnEnd = func(r Ref) { l.ended = append(l.ended, r) }
	l.OnError = func(err error) { l.errs = append(l.errs, err) }
	l.save(DeviceConfig{ID: "sw1", Name: "core", Addr: sw.pc.LocalAddr().String(), Community: "public", Enabled: true, IntervalSec: 60, Confirm: 1, Ports: ports})
	return l
}

func (l *watchLab) save(d DeviceConfig) {
	l.t.Helper()
	if err := l.Save([]DeviceConfig{d}); err != nil {
		l.t.Fatal(err)
	}
}

func (l *watchLab) device() DeviceConfig { return l.devices[0] }

// poll polls once, a minute later, and returns the new alerts as "rule key" with a + for a recovery.
func (l *watchLab) poll() string {
	l.now = l.now.Add(time.Minute)
	l.sw.set(func() { l.sw.uptime += 6000 })
	l.alerts = nil
	l.tick(context.Background(), l.now)
	var out []string
	for _, a := range l.alerts {
		if a.Host != "core" || a.Addr != "127.0.0.1" || a.Source != "traffic" {
			l.t.Errorf("maintenance windows and the device page go by these: %+v", a)
		}
		s := a.Rule + " " + a.Key
		if a.Recovered {
			s = "+" + s
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

func (l *watchLab) want(got, want string) {
	l.t.Helper()
	if got != want {
		l.t.Fatalf("got %q, want %q", got, want)
	}
}

func on(index int, name string) PortRule { return PortRule{Index: index, Name: name, Enabled: true} }

// A switch that numbers its interfaces anew after a restart: the monitor went on with the numbers, and reported
// another port's state under the old name.
func TestPortsAreFollowedByName(t *testing.T) {
	sw := newLabSwitch(t, "Gi1", "Gi2", "Gi3", "Gi4")
	l := newWatchLab(t, sw, on(1, "Gi1"), on(2, "Gi2"), PortRule{Index: 3, Name: "Gi3"}, PortRule{Index: 9, Name: "if9"})
	sw.set(func() { sw.oper[2] = 2 })
	l.want(l.poll(), "Port link down core/Gi2/link")

	sw.set(func() { // a new module takes the first numbers, and Gi3 is gone
		sw.uptime = 0
		sw.names = map[int]string{1: "Te1", 2: "Te2", 3: "Gi1", 4: "Gi2", 5: "Gi4"}
		sw.oper = map[int]int{1: 2, 2: 1, 3: 1, 4: 2, 5: 1}
	})
	l.want(l.poll(), "") // Te1 is down and Te2 is up; neither is ours
	var got []string
	for _, p := range l.device().Ports {
		got = append(got, fmt.Sprintf("%s=%d", p.Name, p.Index))
	}
	l.want(strings.Join(got, " "), "Gi1=3 Gi2=4 Gi3=5 if9=9")
	l.want(l.poll(), "") // Gi2 is still down, and was reported
	sw.set(func() { sw.oper[4] = 1 })
	l.want(l.poll(), "+Port link down core/Gi2/link")

	again := New(l.path)
	if err := again.Load(); err != nil || again.devices[0].Ports[0].Index != 3 {
		t.Fatalf("the new numbers must be saved: %+v %v", again.devices, err)
	}
}

// A module that is taken out: say so instead of watching whatever has the number now, and find the port when it is back.
func TestPortThatIsGone(t *testing.T) {
	sw := newLabSwitch(t, "Gi1", "Gi2")
	l := newWatchLab(t, sw, on(1, "Gi1"), on(2, "Gi2"))
	l.want(l.poll(), "")
	sw.set(func() {
		sw.uptime = 0
		sw.names, sw.oper = map[int]string{1: "Gi2", 2: "Te1"}, map[int]int{1: 1, 2: 2}
	})
	l.want(l.poll(), "")
	l.want(l.poll(), "")
	if e := l.Snapshot()[0].LastError; !strings.HasSuffix(e, "no port of this name any more: Gi1") {
		t.Fatalf("%q", e)
	}
	sw.set(func() { sw.names[3], sw.oper[3] = "Gi1", 2 })
	for range int(goneRecheck / time.Minute) {
		l.poll()
	}
	l.want(l.poll(), "")
	if e := l.Snapshot()[0].LastError; e != "" || len(l.errs) != 0 {
		t.Fatalf("%q %v", e, l.errs)
	}
	if p := l.device().Ports; p[0].Index != 3 || p[1].Index != 1 {
		t.Fatalf("%+v", p)
	}
}

// Names set over the API need not be those of the device: they are no proof that anything moved.
func TestOwnPortNamesAreLeftAlone(t *testing.T) {
	sw := newLabSwitch(t, "Gi1", "Gi2")
	l := newWatchLab(t, sw, on(1, "uplink"), on(2, "long Gi2"))
	sw.set(func() { sw.oper[1] = 2 })
	l.want(l.poll(), "Port link down core/uplink/link")
	if p := l.device().Ports; p[0].Index != 1 || p[1].Index != 2 || l.Snapshot()[0].LastError != "" {
		t.Fatalf("%+v", p)
	}
}

// Pausing, removing or renaming what an alert is about left the incident open for ever.
func TestAlertsEndWhenMonitoringEnds(t *testing.T) {
	down := func(sw *labSwitch) { sw.set(func() { sw.oper[1], sw.oper[2] = 2, 2 }) }
	link1, link2 := Ref{RuleLink, "core/Gi1/link"}, Ref{RuleLink, "core/Gi2/link"}
	for name, c := range map[string]struct {
		change func(*DeviceConfig)
		ended  []Ref
		again  string // what the next poll reports
	}{
		"nothing":      {func(d *DeviceConfig) { d.Confirm = 2 }, nil, ""},
		"port paused":  {func(d *DeviceConfig) { d.Ports[0].Paused = true }, []Ref{link1}, ""},
		"port removed": {func(d *DeviceConfig) { d.Ports = d.Ports[1:] }, []Ref{link1}, ""},
		"disabled":     {func(d *DeviceConfig) { d.Enabled = false }, []Ref{link1, link2}, ""},
		"repointed":    {func(d *DeviceConfig) { d.Community = "other" }, []Ref{link1, link2}, "Port link down core/Gi1/link, Port link down core/Gi2/link"},
	} {
		t.Run(name, func(t *testing.T) {
			sw := newLabSwitch(t, "Gi1", "Gi2")
			down(sw)
			l := newWatchLab(t, sw, on(1, "Gi1"), on(2, "Gi2"))
			l.want(l.poll(), "Port link down core/Gi1/link, Port link down core/Gi2/link")
			d := l.device()
			d.Ports = append([]PortRule{}, d.Ports...)
			c.change(&d)
			l.save(d)
			if len(l.ended) == 2 && l.ended[0] != link1 {
				l.ended[0], l.ended[1] = l.ended[1], l.ended[0]
			}
			if !reflect.DeepEqual(l.ended, c.ended) {
				t.Fatalf("ended %+v, want %+v", l.ended, c.ended)
			}
			l.want(l.poll(), c.again)
		})
	}

	sw := newLabSwitch(t, "Gi1", "Gi2")
	down(sw)
	l := newWatchLab(t, sw, on(1, "Gi1"), on(2, "Gi2"))
	l.poll()
	d := l.device()
	d.Ports = append([]PortRule{}, d.Ports...)
	d.Ports[0].Name = "Gi1 (uplink)"
	l.save(d)
	if len(l.ended) != 2 { // both are reported again below, under their present names
		t.Fatalf("%+v", l.ended)
	}
	l.want(l.poll(), "Port link down core/Gi1 (uplink)/link, Port link down core/Gi2/link")

	sw.set(func() { sw.silent = true })
	l.want(l.poll(), "")
	l.ended = nil
	if err := l.Save(nil); err != nil {
		t.Fatal(err)
	}
	if len(l.ended) != 2 {
		t.Fatalf("a deleted device ends everything: %+v", l.ended)
	}
}

// Whether a device that does not answer is an alert is up to the user, and it is none at first.
func TestAlertUnreachableIsASwitch(t *testing.T) {
	sw := newLabSwitch(t, "Gi1")
	l := newWatchLab(t, sw, on(1, "Gi1"))
	turn := func(on bool) {
		d := l.device()
		d.AlertUnreachable = on
		l.save(d)
	}
	l.want(l.poll(), "")
	sw.set(func() { sw.silent = true })
	l.want(l.poll()+l.poll(), "")
	turn(true) // also reports what is wrong already
	l.want(l.poll(), "SNMP device unreachable core/snmp")
	l.want(l.poll(), "")
	turn(false) // ends the open alert, without a word about a recovery
	if !reflect.DeepEqual(l.ended, []Ref{{RuleUnreachable, "core/snmp"}}) {
		t.Fatalf("%+v", l.ended)
	}
	l.want(l.poll(), "")
	turn(true)
	l.want(l.poll(), "SNMP device unreachable core/snmp")
	sw.set(func() { sw.silent = false })
	turn(true)
	l.want(l.poll(), "+SNMP device unreachable core/snmp")

	// After a restart an open alert is taken over with the switch on, and closed without it.
	open := []Ref{{RuleUnreachable, "core/snmp"}}
	if gone := l.Resume(open); len(gone) != 0 {
		t.Fatalf("%+v", gone)
	}
	l.want(l.poll(), "+SNMP device unreachable core/snmp")
	turn(false)
	if gone := l.Resume(open); !reflect.DeepEqual(gone, open) {
		t.Fatalf("%+v", gone)
	}
	l.want(l.poll(), "")
}

// Values that cannot be read raise no alert. The page shows that they are missing, not what they once were.
func TestMissingValuesAreShownAndRaiseNoAlert(t *testing.T) {
	sw := newLabSwitch(t, "Gi1", "Gi2")
	l := newWatchLab(t, sw, on(1, "Gi1"), on(2, "Gi2"))
	seen := func() string {
		s := l.Snapshot()[0]
		out := ""
		for _, p := range s.Live {
			out += fmt.Sprintf("%s %d %v %v, ", p.Name, p.OperStatus, p.HasIn, p.HasOut)
		}
		return out + fmt.Sprint(s.LastError != "")
	}
	traffic := func() {
		sw.set(func() { sw.octets[1], sw.octets[2] = sw.octets[1]+750e6, sw.octets[2]+750e6 }) // 100 Mbps
		l.want(l.poll(), "")
	}
	for range minBaselinePts + 2 {
		traffic()
	}
	const fine = "Gi1 1 true true, Gi2 1 true true, false"
	l.want(seen(), fine)
	for _, c := range []struct {
		name       string
		lose, find func()
		want       string
	}{
		{"no answer at all", func() { sw.silent = true }, func() { sw.silent = false }, "Gi1 0 false false, Gi2 0 false false, true"},
		{"no counters", func() { sw.uncounted = true }, func() { sw.uncounted = false }, "Gi1 1 false false, Gi2 1 false false, false"},
		{"no status", func() { sw.oper[1] = 0 }, func() { sw.oper[1] = 1 }, "Gi1 0 true true, Gi2 1 true true, false"},
		{"status unknown to the device", func() { sw.oper[1] = 4 }, func() { sw.oper[1] = 1 }, "Gi1 4 true true, Gi2 1 true true, false"},
		{"port gone", func() { delete(sw.names, 1) }, func() { sw.names[1] = "Gi1" }, "Gi1 0 false false, Gi2 1 true true, false"},
		{"another port has its number after a restart", func() { sw.names, sw.uptime = map[int]string{1: "Gi2"}, 0 }, func() { sw.names, sw.uptime = map[int]string{1: "Gi1", 2: "Gi2"}, 0 },
			"Gi2 1 true true, Gi1 0 false false, true"},
	} {
		sw.set(c.lose)
		for range 4 {
			traffic()
		}
		if got := seen(); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
		sw.set(c.find)
		for range 12 {
			traffic()
		}
		if got := seen(); got != fine {
			t.Errorf("%s, and back: %s", c.name, got)
		}
	}
}

// The program restarts while a port is down and the port comes back in the meantime.
func TestOpenAlertsAreTakenOverAfterARestart(t *testing.T) {
	sw := newLabSwitch(t, "Gi1", "Gi2")
	l := newWatchLab(t, sw, on(1, "Gi1"), PortRule{Index: 2, Name: "Gi2"})
	gone := l.Resume([]Ref{{RuleLink, "core/Gi1/link"}, {RuleUnreachable, "core/snmp"}, {RuleSurge, "core/Gi1/inbound"}, {RuleDrop, "core/Gi1/outbound"},
		{RuleLink, "core/Gi2/link"}, {RuleLink, "old/Gi1/link"}, {RuleLink, "core/Gi1/inbound"}})
	if want := []Ref{{RuleUnreachable, "core/snmp"}, {RuleLink, "core/Gi2/link"}, {RuleLink, "old/Gi1/link"}, {RuleLink, "core/Gi1/inbound"}}; !reflect.DeepEqual(gone, want) {
		t.Fatalf("nothing watches %+v, want %+v", gone, want)
	}
	if live := l.Snapshot()[0].Live; len(live) != 1 || live[0].Name != "Gi1" || live[0].UpdatedAt != nil {
		t.Fatalf("%+v", live)
	}
	l.want(l.poll(), "+Port link down core/Gi1/link")
	for range minBaselinePts {
		l.want(l.poll(), "")
	}
	l.want(l.poll(), "+Port traffic surge core/Gi1/inbound, +Port traffic drop core/Gi1/outbound")
	l.want(l.poll(), "")

	other := l.Resume([]Ref{{RuleDrop, "core/Gi1/inbound"}, {RuleSurge, "core/Gi1/outbound"}})
	if len(other) != 0 {
		t.Fatalf("%+v", other)
	}
	l.want(l.poll(), "+Port traffic drop core/Gi1/inbound, +Port traffic surge core/Gi1/outbound")
}

// rates feeds one port with traffic and returns the alerts, polled every ten minutes.
type rates struct {
	m   *Monitor
	d   DeviceConfig
	dr  *deviceRuntime
	now time.Time
	oct uint64
}

func newRates(t *testing.T) *rates {
	d := DeviceConfig{ID: "sw", Name: "core", Addr: "10.0.0.1", Enabled: true, IntervalSec: 600, Confirm: 1,
		Ports: []PortRule{{Index: 1, Name: "Gi1", Enabled: true, MinMbps: 1, UpPct: 50, DownPct: 50}}}
	return &rates{m: New(filepath.Join(t.TempDir(), "p.json")), d: d, dr: &deviceRuntime{ports: map[int]*portRuntime{}}, now: time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)}
}

func (r *rates) at(mbps float64) []rules.Alert {
	r.now = r.now.Add(10 * time.Minute)
	r.oct += uint64(mbps * 1e6 / 8 * 600)
	return r.m.ingestLocked(r.d, r.dr, []PortInfo{{Index: 1, Name: "Gi1", OperStatus: 1, InOctets: r.oct, Counter64: true, NoOut: true}}, r.now)
}

// A customer moved, and the port carries three times as much from now on: "surge" for ever, and no alert about it ever again.
func TestNewTrafficLevelBecomesNormal(t *testing.T) {
	r := newRates(t)
	for range 5 {
		r.at(100)
	}
	if a := r.at(300); len(a) != 1 || a[0].Rule != RuleSurge || a[0].Recovered {
		t.Fatalf("%+v", a)
	}
	polls := 0
	var end []rules.Alert
	for ; len(end) == 0 && polls < 1000; polls++ {
		end = r.at(300 + float64(polls%3))
	}
	if polls != 24*6 || !end[0].Recovered || !strings.Contains(end[0].Message, "for 24 hours: 301.00 Mbps is the baseline from now on, it was 100.00 Mbps") {
		t.Fatalf("after %d polls: %+v", polls, end)
	}
	if a := r.at(300); len(a) != 0 {
		t.Fatalf("%+v", a)
	}
	if a := r.at(100); len(a) != 1 || a[0].Rule != RuleDrop {
		t.Fatalf("measured from the new level: %+v", a)
	}
}

// From one extreme to the other: the surge is over, and the drop is a problem of its own.
func TestSurgeThatTurnsIntoADrop(t *testing.T) {
	r := newRates(t)
	for range 5 {
		r.at(100)
	}
	r.at(300)
	if a := r.at(10); len(a) != 1 || !a[0].Recovered || a[0].Rule != RuleSurge {
		t.Fatalf("%+v", a)
	}
	if a := r.at(10); len(a) != 1 || a[0].Recovered || a[0].Rule != RuleDrop {
		t.Fatalf("%+v", a)
	}
}

// A 32-bit counter that starts again after a restart of the device looks like one that passed its end.
func TestCounterResetIsNoSurge(t *testing.T) {
	for _, c := range []struct {
		prev, cur uint64
		mbps      float64
		speed     int64
		ok        bool
	}{
		{100, 200, 5000, 1000, true}, // counted up: the device knows
		{200, 100, 572, 1000, true},  // a real wrap
		{200, 100, 1050, 1000, true},
		{200, 100, 1101, 1000, false},
		{200, 100, 572, 100, false},
		{200, 100, 572, 0, true}, // speed unknown
	} {
		if got := plausible(c.prev, c.cur, c.mbps, c.speed); got != c.ok {
			t.Errorf("%+v: %v", c, got)
		}
	}
	r := newRates(t)
	in := func(octets uint64) *portRuntime {
		r.now = r.now.Add(time.Minute)
		r.m.ingestLocked(r.d, r.dr, []PortInfo{{Index: 1, Name: "Gi1", OperStatus: 1, SpeedMbps: 100, InOctets: octets, OutOctets: octets}}, r.now)
		return r.dr.ports[1]
	}
	in(3_000_000_000)
	in(3_000_750_000)
	if pr := in(1000); pr.status.InMbps != 0.1 || pr.status.OutMbps != 0.1 || len(pr.in.samples) != 1 {
		t.Fatalf("%+v", pr.status)
	}
}

// One switch that does not answer used to hold up every other one for up to a minute.
func TestSilentDeviceDelaysNobody(t *testing.T) {
	dead, alive := newLabSwitch(t, "Gi1"), newLabSwitch(t, "Gi1")
	dead.set(func() { dead.silent = true })
	m := New(filepath.Join(t.TempDir(), "portmon.json"))
	m.timeout = 300 * time.Millisecond
	var devs []DeviceConfig
	for i, sw := range []*labSwitch{dead, alive} {
		devs = append(devs, DeviceConfig{ID: fmt.Sprint(i), Name: fmt.Sprint("sw", i), Addr: sw.pc.LocalAddr().String(), Community: "public", Enabled: true, IntervalSec: 10, Confirm: 1, Ports: []PortRule{on(1, "Gi1")}})
	}
	if err := m.Save(devs); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	first := m.launch(t.Context(), now)
	polled := func(at time.Time) bool {
		s := m.Snapshot()[1]
		return s.LastPoll != nil && !s.LastPoll.Before(at.Truncate(time.Microsecond))
	}
	for i := range 3 {
		at := now.Add(time.Duration(i) * 20 * time.Second)
		if i > 0 {
			m.launch(t.Context(), at)
		}
		for deadline := time.Now().Add(250 * time.Millisecond); ; time.Sleep(time.Millisecond) {
			m.mu.Lock()
			busy := m.rt["1"].polling
			m.mu.Unlock()
			if !busy {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("round %d waits for the silent device", i)
			}
		}
		if !polled(at) {
			t.Fatalf("round %d: the other device was not polled", i)
		}
	}
	first.Wait()
}
