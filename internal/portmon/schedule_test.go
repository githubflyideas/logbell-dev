package portmon

import (
	"context"
	"fmt"
	"maps"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// clock runs the monitor as in real operation, one tick each second. Port n carries mbps[n], and lazy is
// how many seconds the device lets pass between two updates of its counters.
type clock struct {
	*watchLab
	start time.Time
	mbps  map[int]float64
	lazy  int
	real  map[int]float64     // octets that passed
	reads map[int][]time.Time // when each port was read
}

func newClock(t *testing.T, d DeviceConfig, sw *labSwitch) *clock {
	l := newWatchLab(t, sw, d.Ports...)
	d.ID, d.Name, d.Addr, d.Community, d.Enabled = "sw1", "core", sw.pc.LocalAddr().String(), "public", true
	l.save(d)
	return &clock{watchLab: l, start: l.now, mbps: map[int]float64{}, lazy: 1, real: map[int]float64{}, reads: map[int][]time.Time{}}
}

func (c *clock) run(seconds int) {
	for range seconds {
		c.now = c.now.Add(time.Second)
		c.sw.set(func() {
			c.sw.uptime += 100
			for i, m := range c.mbps {
				c.real[i] += m * 1e6 / 8
				if int(c.now.Sub(c.start).Seconds())%c.lazy == 0 {
					c.sw.octets[i] = uint64(c.real[i])
				}
			}
		})
		var before map[int]time.Time
		if dr := c.rt["sw1"]; dr != nil {
			before = maps.Clone(dr.read)
		}
		c.tick(context.Background(), c.now)
		for i, at := range c.rt["sw1"].read {
			if !at.Equal(before[i]) {
				c.reads[i] = append(c.reads[i], at)
			}
		}
	}
}

func threshold(index int, name string) PortRule {
	return PortRule{Index: index, Name: name, Enabled: true, MinMbps: 1, UpPct: 50, DownPct: 50}
}

// A reading comes at the interval or earlier, never too early for a rate, and settles on the grid of the device.
func TestGridOfADevice(t *testing.T) {
	d := DeviceConfig{ID: "sw1"}
	for _, every := range []time.Duration{10 * time.Second, 45 * time.Second, time.Minute, time.Hour} {
		at := time.Unix(1_800_000_017, 0)
		var last time.Duration
		for i := range 6 {
			next := d.next(at, every)
			last = next.Sub(at)
			if last < every/2 || last > every {
				t.Errorf("every %v, reading %d: %v later", every, i, last)
			}
			at = next
		}
		if last != every {
			t.Errorf("every %v is not regular in the end: %v", every, last)
		}
	}
}

// Two hundred switches at one minute: about three each second, and not all of them at once.
func TestDevicesAreSpreadOverTime(t *testing.T) {
	begin := time.Unix(1_800_000_000, 0)
	at := map[int64]int{}
	for i := range 200 {
		d := DeviceConfig{ID: fmt.Sprintf("sw-%d-10-0-0-%d", i, i)}
		at[d.next(d.next(d.next(begin, time.Minute), time.Minute), time.Minute).Unix()%60]++
	}
	if most := slices.Max(slices.Collect(maps.Values(at))); most > 12 || len(at) < 45 {
		t.Errorf("%d devices in one second, %d seconds used", most, len(at))
	}
}

func TestPortsHaveTheirOwnInterval(t *testing.T) {
	sw := newLabSwitch(t, "Gi1", "Gi2", "Gi3")
	fast, slow := on(1, "Gi1"), on(3, "Gi3")
	fast.IntervalSec, slow.IntervalSec = 10, 300
	c := newClock(t, DeviceConfig{IntervalSec: 60, Confirm: 2, Ports: []PortRule{fast, on(2, "Gi2"), slow}}, sw)
	c.run(900) // the first readings come sooner
	c.reads = map[int][]time.Time{}
	c.run(1200)
	for i, want := range map[int]int{1: 120, 2: 20, 3: 4} {
		if n := len(c.reads[i]); n != want {
			t.Errorf("port %d was read %d times in 20 minutes, want %d", i, n, want)
		}
	}
	for _, at := range c.reads[3] {
		if !slices.Contains(c.reads[1], at) || !slices.Contains(c.reads[2], at) {
			t.Errorf("the ports do not share a request at %v", at)
		}
	}
	// What the page shows, and what is kept.
	live := c.Snapshot()[0].Live
	if live[0].EverySec != 10 || live[1].EverySec != 60 || live[2].EverySec != 300 {
		t.Errorf("%+v", live)
	}
	again := New(c.path)
	if err := again.Load(); err != nil || again.devices[0].Ports[0].IntervalSec != 10 || again.devices[0].Ports[1].IntervalSec != 0 {
		t.Errorf("%v %+v", err, again.devices)
	}
	// A slower one takes effect at once, without a burst of requests to the others.
	d := c.device()
	d.Ports = slices.Clone(d.Ports)
	d.Ports[0].IntervalSec = 0
	c.save(d)
	c.reads = map[int][]time.Time{}
	c.run(600)
	if n := len(c.reads[1]); n < 10 || n > 12 {
		t.Errorf("read %d times in 10 minutes after the change to 60 seconds", n)
	}
}

func TestIntervalOfAPortIsChecked(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "p.json"))
	for s, ok := range map[int]bool{0: true, 10: true, 3600: true, 9: false, -1: false, 3601: false} {
		p := on(1, "Gi1")
		p.IntervalSec = s
		err := m.Save([]DeviceConfig{{ID: "a", Addr: "192.0.2.1", Community: "x", Ports: []PortRule{p}}})
		if (err == nil) != ok {
			t.Errorf("%d seconds: %v", s, err)
		}
	}
}

// Asking for many confirmations was a wish for a slow alert; an update must not make it a quick one.
func TestQuickConfirmationOfOldSettings(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		confirm int
		set     *bool
		want    bool
	}{{0, nil, true}, {1, nil, true}, {2, nil, true}, {3, nil, false}, {5, &yes, true}, {2, &no, false}} {
		d := DeviceConfig{Addr: "192.0.2.1", Confirm: c.confirm, QuickConfirm: c.set}
		normalizeDevice(&d)
		if d.quick() != c.want {
			t.Errorf("%d confirmations: quick %v", c.confirm, d.quick())
		}
	}
}

// With the default settings a port that is down was reported after up to two minutes. Now it takes 70 seconds
// at most, whenever it happens. Traffic is an average, so that a change right before a reading shows one later.
func TestTroubleIsConfirmedQuickly(t *testing.T) {
	sw := newLabSwitch(t, "Gi1", "Gi2")
	c := newClock(t, DeviceConfig{IntervalSec: 60, Confirm: 2, Ports: []PortRule{threshold(1, "Gi1"), threshold(2, "Gi2")}}, sw)
	c.mbps = map[int]float64{1: 100, 2: 100}
	c.run(20)
	if live := c.Snapshot()[0].Live; !live[0].HasIn {
		t.Errorf("the first rate is there after ten seconds: %+v", live[0])
	}
	c.run(600)
	if len(c.alerts) > 0 {
		t.Fatalf("steady traffic: %+v", c.alerts)
	}
	for _, offset := range []int{1, 14, 28, 45} { // some seconds into the minute
		c.run(offset)
		began := c.now
		c.mbps[1] = 400
		c.sw.set(func() { c.sw.oper[2] = 2 })
		c.mbps[2] = 0
		c.run(85)
		took := map[string]time.Duration{}
		for _, a := range c.alerts {
			if !a.Recovered {
				took[a.Rule+" "+a.Key] = a.Time.Sub(began)
			}
		}
		for what, limit := range map[string]time.Duration{RuleSurge + " core/Gi1/inbound": 85 * time.Second, RuleDrop + " core/Gi2/outbound": 85 * time.Second, RuleLink + " core/Gi2/link": 71 * time.Second} {
			if d, ok := took[what]; !ok || d > limit {
				t.Errorf("began %d seconds in: %s after %v (%v)", offset, what, d, ok)
			}
		}
		// It is over: that is confirmed at the same pace, and then the ports go back to their interval.
		c.alerts = nil
		c.mbps = map[int]float64{1: 100, 2: 100}
		c.sw.set(func() { c.sw.oper[2] = 1 })
		c.run(30)
		if n := len(c.alerts); n != 5 {
			t.Errorf("%d of 5 alerts are over after 30 seconds: %+v", n, c.alerts)
		}
		c.reads = map[int][]time.Time{}
		c.alerts = nil
		c.run(300)
		if n := len(c.reads[1]); n > 7 || len(c.alerts) > 0 {
			t.Errorf("back to normal: read %d times in five minutes, %+v", n, c.alerts)
		}
	}
	if base := c.rt["sw1"].ports[1].in.lastBase; base < 99 || base > 101 {
		t.Errorf("what is normal was not learned from the disturbance: %v", base)
	}
}

// A port that stays down is not asked every ten seconds for days, and a moment of trouble is none.
func TestQuickPaceEnds(t *testing.T) {
	sw := newLabSwitch(t, "Gi1")
	c := newClock(t, DeviceConfig{IntervalSec: 60, Confirm: 2, Ports: []PortRule{on(1, "Gi1")}}, sw)
	c.run(300)
	c.sw.set(func() { c.sw.oper[1] = 2 })
	c.run(700)
	c.reads = map[int][]time.Time{}
	c.run(1200)
	if n := len(c.reads[1]); n < 19 || n > 22 {
		t.Errorf("down for 20 minutes: read %d times in the next 20", n)
	}
	c.want(fmt.Sprint(len(c.alerts)), "1")
	if w := c.alerts[0].Window; !strings.HasSuffix(w, "s") || len(w) > 3 {
		t.Errorf("observed for %q", w)
	}
}

// Without the option everything takes as long as the interval says.
func TestSlowConfirmationWhenAskedFor(t *testing.T) {
	sw, off := newLabSwitch(t, "Gi1"), false
	c := newClock(t, DeviceConfig{IntervalSec: 60, Confirm: 5, QuickConfirm: &off, Ports: []PortRule{on(1, "Gi1")}}, sw)
	c.run(300)
	began := c.now
	c.sw.set(func() { c.sw.oper[1] = 2 })
	c.run(400)
	if len(c.alerts) != 1 || c.alerts[0].Time.Sub(began) < 4*time.Minute {
		t.Errorf("%+v", c.alerts)
	}
}

// Many devices bring their counters up to date only every half minute. Read every ten seconds, that looked
// like no traffic twice and three times the traffic then.
func TestLazyCountersAreNoTrouble(t *testing.T) {
	sw := newLabSwitch(t, "Gi1", "Gi2")
	fast := threshold(1, "Gi1")
	fast.IntervalSec = 10
	c := newClock(t, DeviceConfig{IntervalSec: 60, Confirm: 2, Ports: []PortRule{fast, threshold(2, "Gi2")}}, sw)
	c.lazy = 30
	c.mbps = map[int]float64{1: 100, 2: 100}
	c.run(1800)
	if len(c.alerts) > 0 {
		t.Fatalf("steady traffic: %+v", c.alerts)
	}
	began := c.now
	c.mbps[1] = 0 // the link stays up, but nothing passes any more
	c.run(120)
	if len(c.alerts) != 2 || c.alerts[0].Rule != RuleDrop || c.alerts[0].Time.Sub(began) > 90*time.Second {
		t.Errorf("no traffic since %v: %+v", began, c.alerts)
	}
}

// A device that does not answer is asked again soon until that is certain, and then less and less often.
func TestUnreachableDeviceIsLeftAlone(t *testing.T) {
	sw := newLabSwitch(t, "Gi1")
	c := newClock(t, DeviceConfig{IntervalSec: 60, Confirm: 2, Ports: []PortRule{on(1, "Gi1")}}, sw)
	c.timeout = 5 * time.Millisecond
	c.run(120)
	var tried []int
	c.sw.set(func() { c.sw.silent, c.sw.asked = true, 0 })
	began := c.now
	for range 2400 {
		n := c.rt["sw1"].failRun
		c.run(1)
		if c.rt["sw1"].failRun > n {
			tried = append(tried, int(c.now.Sub(began).Seconds()))
		}
	}
	if len(c.alerts) != 1 || c.alerts[0].Rule != RuleUnreachable || c.alerts[0].Time.Sub(began) > 100*time.Second || c.alerts[0].Window != "30s" {
		t.Fatalf("%+v", c.alerts)
	}
	var gaps []int
	for i := range tried[1:] {
		gaps = append(gaps, tried[i+1]-tried[i])
	}
	if want := []int{10, 10, 10, 60, 120, 240, 300, 300}; !slices.Equal(gaps[:len(want)], want) {
		t.Errorf("tried again after %v seconds, want %v", gaps, want)
	}
	if c.sw.asked != 2*len(tried) {
		t.Errorf("%d requests for %d attempts, want two for each", c.sw.asked, len(tried))
	}
	s := c.Snapshot()[0]
	if s.NextPoll == nil || s.NextPoll.Sub(c.now) > 5*time.Minute || !strings.Contains(s.LastError, "timeout") {
		t.Errorf("next attempt %v, %q", s.NextPoll, s.LastError)
	}
	// Saving means "try again now", and the answer ends the alert.
	c.sw.set(func() { c.sw.silent = false })
	c.alerts = nil
	c.save(c.device())
	c.run(1)
	c.want(fmt.Sprint(len(c.alerts), c.alerts[0].Recovered), "1 true")
	c.reads = map[int][]time.Time{}
	c.run(300)
	if n := len(c.reads[1]); n < 5 || n > 7 {
		t.Errorf("read %d times in five minutes after it came back", n)
	}
}

// A power failure at one site: the dead switches do not delay the others.
func TestManyDeadDevicesDelayNobody(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "p.json"))
	m.timeout = 100 * time.Millisecond
	device := func(name, addr string) DeviceConfig {
		return DeviceConfig{ID: name, Name: name, Addr: addr, Community: "public", Enabled: true, IntervalSec: 10, Ports: []PortRule{on(1, "Gi1")}}
	}
	var devs []DeviceConfig
	for i := range 40 {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		devs = append(devs, device(fmt.Sprint("dead", i), pc.LocalAddr().String()))
	}
	devs = append(devs, device("alive", newLabSwitch(t, "Gi1").pc.LocalAddr().String()))
	if err := m.Save(devs); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	m.tick(t.Context(), now) // everybody was there until now: the first round takes its time
	round := m.launch(t.Context(), now.Add(20*time.Second))
	defer round.Wait()
	for deadline := time.Now().Add(150 * time.Millisecond); ; time.Sleep(time.Millisecond) {
		if s := m.Snapshot()[40]; s.LastPoll.After(now.Add(19 * time.Second)) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the switch that answers waits for the dead ones")
		}
	}
}
