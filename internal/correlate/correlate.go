// Package correlate is the incident-recognition layer: it sits between the rule engine and notifications.
//
// It never holds, merges away, or silences an alert: every rule hit is emitted
// immediately and notified on its own. What it adds is context only:
//   - after a parent event (reboot, board failure, bulk outage), network alerts
//     from the same device are marked with the incident title (Alert.Merged)
//     so the console can group them, but each one still notifies separately;
//   - many ports down in one slot in a short time is judged a board failure;
//     many down across slots is a bulk outage. That judgement is an extra
//     alert of its own, sent immediately, on top of the per-port alerts.
package correlate

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

// Incident-recognition parameters are fixed: chosen well for the user, with no extra knobs.
const (
	incidentMin   = 10
	boardMin      = 8
	massMin       = 12
	massWindowSec = 60
)

// Network and protocol events that get marked with the incident title while an incident is active.
var networkEvents = map[string]bool{}

func init() {
	for _, e := range []string{"port_down", "port_up", "port_admin_down", "port_errdisable", "port_speed_change", "port_crc_error", "optic_alarm",
		"stp_change", "loop", "stack_split", "bgp_down", "bgp_up", "ospf_down", "ospf_up", "isis_down", "isis_up", "bfd_down", "ldp_down", "vpn_down",
		"ha_switch", "a10_slb_down", "a10_vip_down"} {
		networkEvents[e] = true
	}
}

type incident struct {
	title string
	start time.Time
	until time.Time // 0 means until explicitly ended (e.g. unreachable)
}

type portDown struct {
	t    time.Time
	name string // as originally written on the device
	slot string // normalised slot, computed once on insert
}

type device struct {
	name     string
	inc      *incident
	downs    map[string]portDown
	reported map[string]time.Time
}

// Correlator recognises incidents and marks related alerts; it is safe for concurrent use.
type Correlator struct {
	Emit func(rules.Alert) // output: store it and notify it (Merged is only a grouping mark, never a reason to skip)

	mu   sync.Mutex
	devs map[string]*device
	now  func() time.Time
}

func (c *Correlator) dev(addr, name string) *device {
	d := c.devs[addr]
	if d == nil {
		d = &device{reported: map[string]time.Time{}, downs: map[string]portDown{}}
		c.devs[addr] = d
	}
	if name != "" {
		d.name = name
	}
	if d.name == "" {
		d.name = addr
	}
	return d
}

// New creates a correlator (on by default, fixed parameters).
func New(emit func(rules.Alert)) *Correlator {
	return &Correlator{Emit: emit, devs: map[string]*device{}, now: time.Now}
}

// Observe processes every log line (called before the rule engine), recognising reboots, board failures, and bulk outages.
func (c *Correlator) Observe(m *syslog.Message) {
	c.mu.Lock()
	var out []rules.Alert
	defer func() {
		c.mu.Unlock()
		for _, a := range out {
			c.Emit(a)
		}
	}()
	now := m.Received
	d := c.dev(key(m.Source, m.Host), m.Host)
	if m.HasEvent("reboot") {
		c.open(d, now, fmt.Sprintf("%s restart", d.name), incidentMin*time.Minute)
	}
	if m.HasEvent("stack_split") {
		c.open(d, now, fmt.Sprintf("%s stack / MLAG split", d.name), boardMin*time.Minute)
	}
	if m.HasEvent("port_down") {
		out = append(out, c.portDown(d, m)...)
	}
}

// open starts (or extends) an incident on a device; later network alerts from the same device are marked with its title.
func (c *Correlator) open(d *device, now time.Time, title string, dur time.Duration) {
	until := time.Time{}
	if dur > 0 {
		until = now.Add(dur)
	}
	if d.inc != nil {
		if !d.inc.until.IsZero() && (until.IsZero() || until.After(d.inc.until)) {
			d.inc.until = until
		}
		return
	}
	d.inc = &incident{title: title, start: now, until: until}
}

func slotOfCanon(p string) string {
	if i := strings.LastIndexAny(p, "/:"); i > 0 {
		return p[:i]
	}
	return ""
}

func (c *Correlator) portDown(d *device, m *syslog.Message) []rules.Alert {
	return c.detectPorts(d, m)
}

func (c *Correlator) detectPorts(d *device, m *syslog.Message) []rules.Alert {
	name := m.Fields["interface"]
	if name == "" {
		return nil
	}
	now := m.Received
	win := time.Duration(massWindowSec) * time.Second
	canon := canonIface(name)
	d.downs[canon] = portDown{t: now, name: name, slot: slotOfCanon(canon)}
	bySlot := map[string]map[string]string{}
	all := map[string]string{}
	for k, p := range d.downs { // at most a few hundred ports per device; only comparisons and counting
		if now.Sub(p.t) > win {
			delete(d.downs, k)
			continue
		}
		if bySlot[p.slot] == nil {
			bySlot[p.slot] = map[string]string{}
		}
		bySlot[p.slot][k] = p.name
		all[k] = p.name
	}
	incDur := time.Duration(incidentMin) * time.Minute
	var out []rules.Alert
	mk := func(rule, text string, ports map[string]string) rules.Alert {
		names := make([]string, 0, len(ports))
		for _, n := range ports {
			names = append(names, n)
		}
		sortPorts(names)
		return rules.Alert{Time: now, Rule: rule, Key: d.name, Host: d.name, Addr: m.Source, Source: "smart", Level: "crit",
			Severity: "critical", Count: len(ports), Window: win.String(), Text: text, Message: text, Details: names,
			Events: []string{"port_down"}}
	}
	if d.inc != nil && strings.Contains(d.inc.title, "restart") {
		return nil // ports down after a reboot belong to the reboot incident
	}
	for s, ports := range bySlot {
		if s == "" || len(ports) < boardMin {
			continue
		}
		key := "board:" + s
		if t, ok := d.reported[key]; ok && now.Sub(t) < incDur {
			continue
		}
		d.reported[key] = now
		for _, n := range ports { // show the slot as written on the device, e.g. GigabitEthernet2/0
			if i := strings.LastIndexAny(n, "/:"); i > 0 {
				s = n[:i]
			}
			break
		}
		title := fmt.Sprintf("%s board %s fault", d.name, s)
		c.open(d, now, title, incDur)
		out = append(out, mk("board fault", fmt.Sprintf("%s: within %s, slot %s has %d ports down; suspected board fault or power loss",
			title, fmtDur(win), s, len(ports)), ports))
	}
	if len(out) == 0 && len(all) >= massMin && !c.active(d, now) {
		if t, ok := d.reported["mass"]; !ok || now.Sub(t) >= incDur {
			d.reported["mass"] = now
			title := fmt.Sprintf("%s multiple ports down", d.name)
			c.open(d, now, title, incDur)
			out = append(out, mk("multiple ports down", fmt.Sprintf("%s: within %s, %d ports are down; possibly an upstream, power or device fault",
				title, fmtDur(win), len(all)), all))
		}
	}
	return out
}

// isNetwork reports whether an alert is a network alert that can be marked with an incident title.
func isNetwork(a *rules.Alert) bool {
	for _, e := range a.Events {
		if networkEvents[e] {
			return true
		}
	}
	return false
}

// Device key: source IP + hostname. When relayed via rsyslog and the like, several devices share one source IP and are told apart by hostname.
func key(addr, host string) string { return addr + "|" + strings.ToLower(host) }

func devKey(a *rules.Alert) string { return key(a.Addr, a.Host) }

// find returns the device holding the currently active incident for an alert's device: first by IP+hostname, then by IP.
func (c *Correlator) find(a *rules.Alert, now time.Time) *device {
	for _, k := range []string{devKey(a), key(a.Addr, "")} {
		if d := c.devs[k]; d != nil && c.active(d, now) {
			return d
		}
	}
	return nil
}

// Submit receives alerts produced by the rule engine. Every alert is emitted
// at once; while an incident is active on the device, network alerts are
// marked with the incident title for grouping, and still notify separately.
func (c *Correlator) Submit(a rules.Alert) {
	if isNetwork(&a) {
		c.mu.Lock()
		if d := c.find(&a, c.now()); d != nil {
			a.Merged = d.inc.title
		}
		c.mu.Unlock()
	}
	c.Emit(a)
}

func (c *Correlator) active(d *device, now time.Time) bool {
	return d.inc != nil && (d.inc.until.IsZero() || now.Before(d.inc.until))
}

// natLess is natural ordering: Gi2/0/2 sorts before Gi2/0/10.
func natLess(a, b string) bool {
	for a != "" && b != "" {
		da, db := digits(a), digits(b)
		if da > 0 && db > 0 {
			na, nb := strings.TrimLeft(a[:da], "0"), strings.TrimLeft(b[:db], "0")
			if len(na) != len(nb) {
				return len(na) < len(nb)
			}
			if na != nb {
				return na < nb
			}
			a, b = a[da:], b[db:]
			continue
		}
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		a, b = a[1:], b[1:]
	}
	return len(a) < len(b)
}

func digits(s string) int {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i
}

func sortPorts(s []string) { sort.Slice(s, func(i, j int) bool { return natLess(s[i], s[j]) }) }

// Tick is called every second: expire incidents whose window has ended.
// No summary is sent: every related alert already notified on its own.
func (c *Correlator) Tick(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, d := range c.devs {
		if d.inc != nil && !d.inc.until.IsZero() && !now.Before(d.inc.until) {
			d.inc = nil
		}
	}
}

func fmtDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d seconds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	}
	return fmt.Sprintf("%.1f hours", d.Hours())
}

var ifacePrefix = map[string]string{
	"gigabitethernet": "gi", "gi": "gi", "ge": "gi", "gige": "gi",
	"tengigabitethernet": "te", "te": "te", "tengige": "te", "xgigabitethernet": "te", "xge": "te", "10ge": "te", "xe": "te",
	"twentyfivegige": "twe", "twe": "twe", "25ge": "twe",
	"fortygigabitethernet": "fo", "fortygige": "fo", "fo": "fo", "40ge": "fo",
	"hundredgigabitethernet": "hu", "hundredgige": "hu", "hu": "hu", "100ge": "hu",
	"fastethernet": "fa", "fa": "fa",
	"ethernet": "eth", "eth": "eth", "et": "eth",
	"port-channel": "agg", "po": "agg", "eth-trunk": "agg", "bridge-aggregation": "agg", "aggregateport": "agg", "ae": "agg",
	"vlanif": "vlan", "vlan-interface": "vlan", "vlan": "vlan", "vl": "vlan",
	"loopback": "lo", "lo": "lo",
}

// canonIface returns the canonical form of a port name: TenGigabitEthernet 0/1, Te0/1, and XGE0/1 all give "te0/1".
func canonIface(s string) string {
	s = strings.ToLower(strings.ReplaceAll(s, " ", ""))
	var prefix, rest string
	for _, p := range []string{"100ge", "40ge", "25ge", "10ge"} {
		if strings.HasPrefix(s, p) {
			prefix, rest = p, s[len(p):]
		}
	}
	if prefix == "" {
		i := strings.IndexFunc(s, unicode.IsDigit)
		if i <= 0 {
			return s
		}
		prefix, rest = strings.TrimRight(s[:i], "-_"), s[i:]
	}
	if c, ok := ifacePrefix[prefix]; ok {
		prefix = c
	}
	return prefix + rest
}
