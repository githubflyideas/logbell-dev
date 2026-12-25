package portmon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/secret"
)

const secretMask = "******"

// PortRule defines monitoring thresholds for one interface on a switch.
type PortRule struct {
	Index   int     `json:"index"`
	Name    string  `json:"name"`
	Alias   string  `json:"alias,omitempty"`
	Tag     string  `json:"tag,omitempty"` // user tag shown in alerts
	Enabled bool    `json:"enabled"`
	Paused  bool    `json:"paused,omitempty"` // operator pause: not polled, no alerts, settings kept
	MinMbps float64 `json:"min_mbps"`         // floor: only fire when current or baseline rate >= this
	UpPct   float64 `json:"up_pct"`           // spike percent, 0 = off
	DownPct float64 `json:"down_pct"`         // drop percent, 0 = off
	AbsUp   float64 `json:"abs_up_mbps"`      // spike absolute Mbps, 0 = off
	AbsDown float64 `json:"abs_down_mbps"`    // drop absolute Mbps, 0 = off
	// IntervalSec is how often the port is read, 0 = as often as the device says.
	IntervalSec int   `json:"interval_sec,omitempty"`
	SpeedMbps   int64 `json:"speed_mbps,omitempty"`
	OperStatus  int   `json:"oper_status,omitempty"`
}

// DeviceConfig is one SNMP switch (v2c by default, or v3 USM) configured
// for port traffic spike/drop monitoring.
type DeviceConfig struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Addr        string `json:"addr"`           // switch IP or host; the UDP port is Port
	Port        int    `json:"port,omitempty"` // SNMP UDP port, 0 = 161
	Community   string `json:"community"`
	SNMPVersion string `json:"snmp_version,omitempty"` // "v2c" (default) or "v3"
	V3User      string `json:"v3_user,omitempty"`
	V3AuthProto string `json:"v3_auth_proto,omitempty"`
	V3AuthPass  string `json:"v3_auth_pass,omitempty"`
	V3PrivProto string `json:"v3_priv_proto,omitempty"`
	V3PrivPass  string `json:"v3_priv_pass,omitempty"`
	Enabled     bool   `json:"enabled"`
	IntervalSec int    `json:"interval_sec"`
	Confirm     int    `json:"confirm"`
	// QuickConfirm reads a port every 10 seconds while something looks wrong. Not set in a configuration from
	// before 3.8.0: then it is on, unless more confirmations than usual were asked for.
	QuickConfirm *bool `json:"quick_confirm,omitempty"`
	// AlertUnreachable also raises an alert when the device does not answer, which the page shows in any case.
	// It is off unless set: an outage between Logbell and the switches raises one for every device.
	AlertUnreachable bool       `json:"alert_unreachable"`
	DefaultMin       float64    `json:"default_min_mbps"`
	DefaultUp        float64    `json:"default_up_pct"`
	DefaultDown      float64    `json:"default_down_pct"`
	DefaultAbsUp     float64    `json:"default_abs_up_mbps"`
	DefaultAbsDown   float64    `json:"default_abs_down_mbps"`
	Ports            []PortRule `json:"ports"`
}

// Credentials returns the SNMP credentials for this device.
func (d DeviceConfig) Credentials() Credentials {
	c := Credentials{Version: d.SNMPVersion, Community: d.Community, User: d.V3User,
		AuthProto: d.V3AuthProto, AuthPass: d.V3AuthPass, PrivProto: d.V3PrivProto, PrivPass: d.V3PrivPass}
	c.normalize()
	return c
}

// activePorts returns the ports that are polled and alerted on: enabled
// and not paused. A paused port keeps its configuration but is never
// polled, so it cannot alert either.
func (d DeviceConfig) activePorts() []PortRule {
	var out []PortRule
	for _, pr := range d.Ports {
		if pr.Enabled && !pr.Paused {
			out = append(out, pr)
		}
	}
	return out
}

// Endpoint is the dialable host:port for this device.
func (d DeviceConfig) Endpoint() string {
	ep, err := Endpoint(d.Addr, d.Port)
	if err != nil {
		return d.Addr
	}
	return ep
}

func (d *DeviceConfig) setCredentials(c Credentials) {
	c.normalize()
	d.SNMPVersion, d.Community, d.V3User = c.Version, c.Community, c.User
	d.V3AuthProto, d.V3AuthPass, d.V3PrivProto, d.V3PrivPass = c.AuthProto, c.AuthPass, c.PrivProto, c.PrivPass
}

// PortStatus is the live telemetry snapshot for a monitored port.
type PortStatus struct {
	Index      int        `json:"index"`
	Name       string     `json:"name"`
	Alias      string     `json:"alias,omitempty"`
	OperStatus int        `json:"oper_status"` // 0 = not known, also while the device does not answer
	SpeedMbps  int64      `json:"speed_mbps"`
	InMbps     float64    `json:"in_mbps"`
	OutMbps    float64    `json:"out_mbps"`
	HasIn      bool       `json:"has_in"`           // a real in-rate was computed (false on first sample / no counter)
	HasOut     bool       `json:"has_out"`          // a real out-rate was computed
	NoIn       bool       `json:"no_in,omitempty"`  // device returned no in-octet counter for this port
	NoOut      bool       `json:"no_out,omitempty"` // device returned no out-octet counter for this port
	BaseIn     float64    `json:"base_in_mbps"`
	BaseOut    float64    `json:"base_out_mbps"`
	InState    string     `json:"in_state,omitempty"`   // "", "spike", "drop"
	OutState   string     `json:"out_state,omitempty"`  // "", "spike", "drop"
	EverySec   int        `json:"every_sec"`            // how often the port is read at the moment
	UpdatedAt  *time.Time `json:"updated_at,omitempty"` // nil until first sample; a zero time.Time would still marshal
}

// DeviceStatus merges masked device configuration with runtime status.
type DeviceStatus struct {
	DeviceConfig
	HasCommunity bool         `json:"has_community"`
	HasV3Auth    bool         `json:"has_v3_auth,omitempty"`
	HasV3Priv    bool         `json:"has_v3_priv,omitempty"`
	LastPoll     *time.Time   `json:"last_poll,omitempty"` // nil until first poll; a zero time.Time would still marshal
	NextPoll     *time.Time   `json:"next_poll,omitempty"`
	LastError    string       `json:"last_error,omitempty"`
	Live         []PortStatus `json:"live,omitempty"`
}

type dirState struct {
	samples  []float64
	upRun    int
	downRun  int
	alerting string // "", "spike", "drop"
	lastRate float64
	lastBase float64
	since    time.Time // when the alert was raised, or taken over after a restart
	at       time.Time // the latest reading
	from     time.Time // where the deviation began: the last reading without it
	okRun    int       // normal readings at the quick pace while the alert lasts
	recent   []float64 // the latest rates while the alert lasts
}

type portRuntime struct {
	downRun      int  // consecutive polls with the link down
	downAlerting bool // a link-down alert is outstanding
	upRun        int  // consecutive polls with the link up again while the alert lasts
	linkAt       time.Time
	downFrom     time.Time // the last reading with the link up
	downSince    time.Time // when the alert was raised
	inMoved      time.Time // when the counter was last seen to change
	outMoved     time.Time
	lastInTime   time.Time
	lastOutTime  time.Time
	lastIn       uint64
	lastOut      uint64
	hasLastIn    bool
	hasLastOut   bool
	in           dirState
	out          dirState
	status       PortStatus
}

type deviceRuntime struct {
	lastPoll     time.Time         // last selected-port poll; display only, never a scheduling flag
	next         time.Time         // when something is due again
	read         map[int]time.Time // when each port was last read
	due          bool              // config changed: poll on the next tick instead of waiting a full interval
	lastError    string
	polling      bool
	failRun      int
	failSince    time.Time
	retry        time.Duration // the current wait between attempts on a device that does not answer
	downAlerting bool          // an alert about that is outstanding
	ports        map[int]*portRuntime
	cancel       context.CancelFunc // cancels the in-flight poll, if any
	uptime       uint64             // sysUpTime at the last poll; a smaller value means that the device restarted
	named        time.Time          // when the interface numbers were last checked against the names
	gone         map[int]string     // ports the device no longer has
}

// Monitor runs periodic SNMP polling and emits spike/drop alerts via OnAlert.
type Monitor struct {
	path    string
	OnAlert func(rules.Alert)
	OnEnd   func(Ref)   // an alert was open for something that is no longer monitored
	OnError func(error) // a problem that has no place on the page

	saveMu  sync.Mutex // serializes Save: concurrent double-submits share one tmp path
	boxMu   sync.Mutex
	box     *secret.Box // seals credentials on disk; loaded from secret.key beside the file
	ctx     context.Context
	mu      sync.Mutex
	devices []DeviceConfig
	rt      map[string]*deviceRuntime
	slots   chan struct{} // bounded parallelism: one slow switch must not delay the rest
	slow    chan struct{} // the same for devices that did not answer: many of them must not delay the others
	timeout time.Duration // how long a device has to answer one request
}

// New creates a Monitor storing its configuration at path.
func New(path string) *Monitor {
	return &Monitor{
		path: path,
		rt:   map[string]*deviceRuntime{}, slots: make(chan struct{}, 32), slow: make(chan struct{}, 8), timeout: 3 * time.Second,
	}
}

// sealer returns the box for the data directory holding the config file,
// the same secret.key that seals notification credentials in settings.
func (m *Monitor) sealer() (*secret.Box, error) {
	m.boxMu.Lock()
	defer m.boxMu.Unlock()
	if m.box == nil {
		if err := os.MkdirAll(filepath.Dir(m.path), 0700); err != nil {
			return nil, err
		}
		b, err := secret.Load(filepath.Dir(m.path))
		if err != nil {
			return nil, err
		}
		m.box = b
	}
	return m.box, nil
}

// credentials calls f on every secret field of d, in place.
func credentials(d *DeviceConfig, f func(string) (string, error)) error {
	for _, p := range []*string{&d.Community, &d.V3AuthPass, &d.V3PrivPass} {
		v, err := f(*p)
		if err != nil {
			return err
		}
		*p = v
	}
	return nil
}

// Load reads persisted configuration from disk (missing file is ignored).
// Credentials are sealed on disk; plaintext written by earlier releases
// is accepted and the file is rewritten sealed straight away.
func (m *Monitor) Load() error {
	b, err := os.ReadFile(m.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var devs []DeviceConfig
	if err := json.Unmarshal(b, &devs); err != nil {
		return err
	}
	plain, err := m.unseal(devs)
	if err != nil {
		return err
	}
	// Older builds could save the same switch twice (slow page refresh,
	// operator added it again). Merge duplicates by address before
	// validation, which now rejects them, so an upgrade repairs the
	// config instead of failing to load or polling one switch twice.
	devs = mergeDuplicateDevices(devs)
	if err := validateDevices(devs); err != nil {
		return err
	}
	for i := range devs {
		normalizeDevice(&devs[i])
	}
	if plain {
		m.saveMu.Lock()
		err := m.write(devs)
		m.saveMu.Unlock()
		if err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.devices = devs
	m.mu.Unlock()
	return nil
}

// mergeDuplicateDevices folds entries with the same canonical address into
// the first one, unioning ports by index (an enabled rule wins over a
// disabled copy). It repairs configs written before duplicate addresses
// were rejected, so an upgrade never loses saved ports.
func mergeDuplicateDevices(devs []DeviceConfig) []DeviceConfig {
	out := make([]DeviceConfig, 0, len(devs))
	at := map[string]int{}
	for _, d := range devs {
		canon, err := Endpoint(d.Addr, d.Port)
		if err != nil {
			out = append(out, d)
			continue
		}
		key := strings.ToLower(canon)
		i, dup := at[key]
		if !dup {
			at[key] = len(out)
			out = append(out, d)
			continue
		}
		keep := &out[i]
		if keep.Community == "" || keep.Community == "public" {
			if d.Community != "" {
				keep.Community = d.Community
			}
		}
		if keep.SNMPVersion != "v3" && d.SNMPVersion == "v3" {
			keep.setCredentials(d.Credentials())
		}
		byIndex := make(map[int]int, len(keep.Ports))
		for j, pr := range keep.Ports {
			byIndex[pr.Index] = j
		}
		for _, pr := range d.Ports {
			if j, ok := byIndex[pr.Index]; ok {
				if pr.Enabled && !keep.Ports[j].Enabled {
					keep.Ports[j] = pr
				}
				continue
			}
			byIndex[pr.Index] = len(keep.Ports)
			keep.Ports = append(keep.Ports, pr)
		}
	}
	return out
}

func normalizeDevice(d *DeviceConfig) {
	d.setCredentials(d.Credentials())
	d.Name = strings.TrimSpace(d.Name)
	d.Addr = strings.TrimSpace(d.Addr)
	// Older configs embedded the port in Addr ("10.0.0.1:1161"); split it
	// into Port so the form shows IP and port as separate values.
	if host, embedded, err := splitAddr(d.Addr); err == nil {
		d.Addr = host
		if d.Port == 0 {
			d.Port = embedded
		}
	}
	if d.Port == 0 {
		d.Port = DefaultSNMPPort
	}
	if d.ID == "" {
		d.ID = d.Addr
	}
	if d.Name == "" {
		d.Name = d.Addr
	}
	if d.IntervalSec < minInterval {
		d.IntervalSec = 60
	}
	d.IntervalSec = min(d.IntervalSec, maxInterval)
	if d.Confirm < 1 {
		d.Confirm = 2
	}
	if d.Confirm > 20 {
		d.Confirm = 20
	}
	if d.QuickConfirm == nil {
		on := d.Confirm <= 2
		d.QuickConfirm = &on
	}
	if d.DefaultMin < 0 {
		d.DefaultMin = 0
	}
	if d.DefaultUp < 0 {
		d.DefaultUp = 0
	}
	if d.DefaultDown < 0 {
		d.DefaultDown = 0
	}
	if d.DefaultAbsUp < 0 {
		d.DefaultAbsUp = 0
	}
	if d.DefaultAbsDown < 0 {
		d.DefaultAbsDown = 0
	}
	for i := range d.Ports {
		d.Ports[i].Tag = strings.TrimSpace(d.Ports[i].Tag)
		if d.Ports[i].MinMbps < 0 {
			d.Ports[i].MinMbps = 0
		}
		if d.Ports[i].UpPct < 0 {
			d.Ports[i].UpPct = 0
		}
		if d.Ports[i].DownPct < 0 {
			d.Ports[i].DownPct = 0
		}
		if d.Ports[i].AbsUp < 0 {
			d.Ports[i].AbsUp = 0
		}
		if d.Ports[i].AbsDown < 0 {
			d.Ports[i].AbsDown = 0
		}
	}
}

const (
	maxDevices     = 256
	maxPortsPerDev = 4096
	maxNameLen     = 128
	maxThreshold   = 1e7 // Mbps / percent sanity ceiling
)

func finiteNonNeg(v float64) bool {
	return v >= 0 && v <= maxThreshold && !math.IsNaN(v) && !math.IsInf(v, 0)
}

// validateDevices rejects impossible or abusive configuration plainly; it
// never silently rewrites values beyond the documented clamps in normalize.
func validateDevices(devs []DeviceConfig) error {
	if len(devs) > maxDevices {
		return fmt.Errorf("too many devices (at most %d)", maxDevices)
	}
	seenAddr := map[string]string{}
	for _, d := range devs {
		canon, err := Endpoint(d.Addr, d.Port)
		if err != nil {
			return err
		}
		key := strings.ToLower(canon)
		if prev, dup := seenAddr[key]; dup {
			return fmt.Errorf("duplicate device address: %s and %s are the same switch (%s)", prev, d.Name, canon)
		}
		seenAddr[key] = d.Name
		if err := validateCredentials(d.Credentials()); err != nil {
			return err
		}
		if len(d.ID) > maxNameLen || len(d.Name) > maxNameLen {
			return errors.New("device ID or name is too long")
		}
		for _, v := range []float64{d.DefaultMin, d.DefaultUp, d.DefaultDown, d.DefaultAbsUp, d.DefaultAbsDown} {
			if !finiteNonNeg(v) {
				return errors.New("invalid default threshold (must be a finite non-negative number)")
			}
		}
		if len(d.Ports) > maxPortsPerDev {
			return fmt.Errorf("too many ports on one device (at most %d)", maxPortsPerDev)
		}
		seenIdx := map[int]bool{}
		for _, pr := range d.Ports {
			if pr.Index <= 0 || pr.Index > 1_000_000 {
				return fmt.Errorf("invalid port index: %d", pr.Index)
			}
			if seenIdx[pr.Index] {
				return fmt.Errorf("duplicate port index: %d", pr.Index)
			}
			seenIdx[pr.Index] = true
			if len(pr.Name) > maxStringLen || len(pr.Alias) > maxStringLen || len(pr.Tag) > maxNameLen {
				return errors.New("port name, description or tag is too long")
			}
			if s := pr.IntervalSec; s != 0 && (s < minInterval || s > maxInterval) {
				return fmt.Errorf("the interval of a port must be %d to %d seconds, or 0 to follow the device", minInterval, maxInterval)
			}
			for _, v := range []float64{pr.MinMbps, pr.UpPct, pr.DownPct, pr.AbsUp, pr.AbsDown} {
				if !finiteNonNeg(v) {
					return errors.New("invalid port threshold (must be a finite non-negative number)")
				}
			}
		}
	}
	return nil
}

// write persists devs atomically with every credential sealed; devs itself
// keeps the plaintext the poller uses. The caller holds saveMu.
func (m *Monitor) write(devs []DeviceConfig) error {
	sealed, err := m.seal(devs)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(sealed, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()      // best effort; the write error is what matters
		_ = os.Remove(tmp) // best-effort cleanup of the temp file on save failure
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()      // best effort; the sync error is what matters
		_ = os.Remove(tmp) // best-effort cleanup of the temp file on save failure
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp) // best-effort cleanup of the temp file on save failure
		return err
	}
	return os.Rename(tmp, m.path)
}

// Save replaces the configuration atomically while preserving existing secrets when masked/blank.
func (m *Monitor) Save(in []DeviceConfig) error {
	m.saveMu.Lock()
	defer m.saveMu.Unlock()
	m.mu.Lock()
	existing := make(map[string]DeviceConfig, len(m.devices))
	for _, d := range m.devices {
		existing[d.ID] = d
	}
	m.mu.Unlock()

	seen := map[string]bool{}
	out := make([]DeviceConfig, 0, len(in))
	for _, d := range in {
		if strings.TrimSpace(d.Addr) == "" {
			return errors.New("the switch address is required")
		}
		if d.ID == "" {
			d.ID = fmt.Sprintf("sw-%d-%s", time.Now().UnixNano(), strings.ReplaceAll(d.Addr, ":", "-"))
		}
		if seen[d.ID] {
			return fmt.Errorf("duplicate device ID: %s", d.ID)
		}
		seen[d.ID] = true
		if d.Community == "" || d.Community == secretMask {
			if prev, ok := existing[d.ID]; ok && prev.Community != "" {
				d.Community = prev.Community
			} else {
				d.Community = "public"
			}
		}
		if prev, ok := existing[d.ID]; ok {
			if d.V3AuthPass == "" || d.V3AuthPass == secretMask {
				d.V3AuthPass = prev.V3AuthPass
			}
			if d.V3PrivPass == "" || d.V3PrivPass == secretMask {
				d.V3PrivPass = prev.V3PrivPass
			}
		}
		normalizeDevice(&d)
		out = append(out, d)
	}

	if err := validateDevices(out); err != nil {
		return err
	}
	if err := m.write(out); err != nil {
		return err
	}
	portKeep := make(map[string]map[int]bool, len(out))
	for _, d := range out {
		km := make(map[int]bool, len(d.Ports))
		for _, pr := range d.Ports {
			// Paused ports drop their runtime state too: resuming starts
			// from a fresh counter baseline, so the first sample after a
			// resume only seeds the baseline and cannot false-alert on
			// traffic that flowed while paused.
			if d.Enabled && pr.Enabled && !pr.Paused {
				km[pr.Index] = true
			}
		}
		portKeep[d.ID] = km
	}
	byID := make(map[string]DeviceConfig, len(out))
	for _, d := range out {
		byID[d.ID] = d
	}
	var cancels []context.CancelFunc
	m.mu.Lock()
	m.devices = out
	// Config changed: poll on the next tick, do not wait a full interval.
	// Mark due instead of zeroing lastPoll: zeroing made every enabled
	// device read "never polled" after any save, even though its selected
	// ports had just been polled. Other devices keep their pace, except one
	// that does not answer: saving is how to say "try again now".
	for id, dr := range m.rt {
		if dr.failRun > 0 || !reflect.DeepEqual(existing[id], byID[id]) {
			dr.due = true
			dr.named = time.Time{} // the page may have sent interface numbers from before a restart of the device
		}
	}
	ctx := m.ctx
	ended := map[Ref]bool{}
	for id, dr := range m.rt {
		cur, ok := byID[id]
		prev := existing[id]
		for ref := range dr.open(prev) {
			ended[ref] = true
		}
		if !ok || prev.Endpoint() != cur.Endpoint() || prev.Credentials() != cur.Credentials() {
			// Deleted, or pointed at another switch/community: stop the
			// in-flight poll now. A stale poller keeps hammering the
			// switch while the operator re-adds it, and the agent drops
			// the discovery requests under that load.
			if dr.cancel != nil {
				cancels = append(cancels, dr.cancel)
			}
			delete(m.rt, id)
			continue
		}
		if prev.Name != cur.Name || !sameNames(prev.Ports, cur.Ports) {
			dr.silent() // alerts are told apart by these names
		}
		keep := portKeep[id]
		for idx := range dr.ports {
			if !keep[idx] {
				delete(dr.ports, idx)
				delete(dr.read, idx)
			}
		}
		if len(keep) == 0 {
			// Nothing is polled any more (device or all ports paused or off): a
			// stale poll error must not keep showing.
			dr.lastError = ""
			dr.failRun, dr.retry = 0, 0
		}
		if len(keep) == 0 || !cur.AlertUnreachable {
			dr.downAlerting = false
		}
		for ref := range dr.open(cur) {
			delete(ended, ref)
		}
	}
	m.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	if m.OnEnd != nil {
		for ref := range ended {
			m.OnEnd(ref)
		}
	}
	if ctx != nil {
		// Poll the selected ports now, not at the next 5s tick, so a
		// just-saved device shows a real last_poll right away.
		m.launch(ctx, time.Now())
	}
	return nil
}

func sameNames(a, b []PortRule) bool {
	names := map[int]string{}
	for _, p := range a {
		names[p.Index] = p.Name
	}
	for _, p := range b {
		if name, ok := names[p.Index]; ok && name != p.Name {
			return false
		}
	}
	return true
}

// ResolveCommunity returns the community to discover with. A typed value
// wins. Blank or the mask means "use the saved one": match by device ID
// first, then by address, so re-adding a saved switch from the add form
// (which has no ID) does not silently fall back to public and time out
// against an agent that drops the wrong community without a reply.
func (m *Monitor) ResolveCommunity(deviceID, addr, provided string) string {
	provided = strings.TrimSpace(provided)
	if provided != "" && provided != secretMask {
		return provided
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.devices {
		if deviceID != "" && d.ID == deviceID && d.Community != "" {
			return d.Community
		}
	}
	want, err := validateAddr(addr)
	if err == nil {
		for _, d := range m.devices {
			if have, err := Endpoint(d.Addr, d.Port); err == nil && have == want && d.Community != "" {
				return d.Community
			}
		}
	}
	return "public"
}

// ResolveCredentials returns the credentials to discover with: typed
// values win, masked/blank secrets fall back to the saved device matched
// by ID, then by address (the re-add path has no ID).
func (m *Monitor) ResolveCredentials(deviceID, addr string, port int, provided Credentials) Credentials {
	provided.normalize()
	m.mu.Lock()
	defer m.mu.Unlock()
	var saved *DeviceConfig
	for i := range m.devices {
		if deviceID != "" && m.devices[i].ID == deviceID {
			saved = &m.devices[i]
			break
		}
	}
	if saved == nil {
		if want, err := Endpoint(addr, port); err == nil {
			for i := range m.devices {
				if have, err := Endpoint(m.devices[i].Addr, m.devices[i].Port); err == nil && have == want {
					saved = &m.devices[i]
					break
				}
			}
		}
	}
	if saved != nil {
		sc := saved.Credentials()
		if provided.Community == "" || provided.Community == secretMask {
			provided.Community = sc.Community
		}
		if provided.Version == "v3" {
			if provided.User == "" {
				provided.User = sc.User
			}
			if provided.AuthPass == "" || provided.AuthPass == secretMask {
				provided.AuthPass = sc.AuthPass
			}
			if provided.PrivPass == "" || provided.PrivPass == secretMask {
				provided.PrivPass = sc.PrivPass
			}
		}
	}
	if provided.Version == "v2c" && (provided.Community == "" || provided.Community == secretMask) {
		provided.Community = "public"
	}
	provided.normalize()
	return provided
}

// Snapshot returns masked device configs merged with live rates and errors.
func (m *Monitor) Snapshot() []DeviceStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]DeviceStatus, 0, len(m.devices))
	for _, d := range m.devices {
		ds := DeviceStatus{
			DeviceConfig: d,
			HasCommunity: d.Community != "",
			HasV3Auth:    d.V3AuthPass != "",
			HasV3Priv:    d.V3PrivPass != "",
		}
		if ds.Community != "" {
			ds.Community = secretMask
		}
		if ds.V3AuthPass != "" {
			ds.V3AuthPass = secretMask
		}
		if ds.V3PrivPass != "" {
			ds.V3PrivPass = secretMask
		}
		if dr := m.rt[d.ID]; dr != nil {
			if !dr.lastPoll.IsZero() {
				lp := dr.lastPoll.UTC() // serialize in UTC; the console converts to browser local time
				if now := time.Now().UTC(); lp.After(now.Add(2 * time.Minute)) {
					lp = now // server clock ahead: never show a future poll time
				}
				ds.LastPoll = &lp
			}
			ds.LastError = dr.lastError
			if d.Enabled && !dr.next.IsZero() && len(d.activePorts()) > 0 {
				next := dr.next.UTC()
				ds.NextPoll = &next
			}
			live := make([]PortStatus, 0, len(dr.ports))
			for _, p := range d.Ports {
				if pr := dr.ports[p.Index]; pr != nil {
					st := pr.status
					st.EverySec = int(d.pace(p, pr, time.Now()) / time.Second)
					live = append(live, st)
				}
			}
			sort.Slice(live, func(i, j int) bool { return live[i].Index < live[j].Index })
			ds.Live = live
		}
		out = append(out, ds)
	}
	return out
}

// Start runs the background polling loop until ctx is canceled.
func (m *Monitor) Start(ctx context.Context) {
	m.mu.Lock()
	m.ctx = ctx
	m.mu.Unlock()
	go func() {
		m.launch(ctx, time.Now())
		tk := time.NewTicker(time.Second)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-tk.C:
				m.launch(ctx, now)
			}
		}
	}()
}

// tick polls what is due and waits for the results.
func (m *Monitor) tick(ctx context.Context, now time.Time) { m.launch(ctx, now).Wait() }

// launch starts polling what is due. A device that is still being polled is left out, so that one which
// does not answer delays nobody else.
func (m *Monitor) launch(ctx context.Context, now time.Time) *sync.WaitGroup {
	m.mu.Lock()
	var due []DeviceConfig
	slots := map[string]chan struct{}{}
	for _, d := range m.devices {
		dr := m.rt[d.ID]
		if dr != nil && (dr.polling || !dr.due && now.Before(dr.next)) {
			continue
		}
		if !d.Enabled || len(d.activePorts()) == 0 {
			continue // disabled, or every monitored port paused: no SNMP at all
		}
		dr = m.runtime(d.ID)
		dr.polling = true
		due = append(due, d)
		slots[d.ID] = m.slots
		if dr.failRun > 0 {
			slots[d.ID] = m.slow
		}
	}
	m.mu.Unlock()

	begin := time.Now()
	var wg sync.WaitGroup
	for _, d := range due {
		wg.Go(func() {
			slot := slots[d.ID]
			slot <- struct{}{}
			defer func() { <-slot }()
			m.pollOne(ctx, d, now.Add(time.Since(begin).Truncate(100*time.Millisecond))) // rates need the time of the reading
		})
	}
	return &wg
}

// pollOne polls a device that launch marked as being polled.
func (m *Monitor) pollOne(ctx context.Context, d DeviceConfig, now time.Time) {
	pctx, cancel := context.WithTimeout(ctx, 60*time.Second) // 300 enabled ports = 20 batched GETs, more when the agent caps PDU size
	m.mu.Lock()
	cur, same := m.current(d)
	dr0 := m.runtime(d.ID)
	var due []PortRule
	if same && cur.Enabled {
		due = cur.duePorts(dr0, now)
	}
	if len(due) == 0 { // changed while this poll waited for its turn, or read a moment ago
		dr0.polling = false
		if same {
			dr0.due, dr0.next = false, cur.nextRead(dr0, now)
		}
		m.mu.Unlock()
		cancel()
		return
	}
	d = cur
	dr0.due = false
	dr0.lastPoll = now  // selected-port poll only; discovery never touches this
	dr0.cancel = cancel // Save cancels this when the device is deleted or repointed
	up, named, gone, failing := dr0.uptime, dr0.named, dr0.gone, dr0.failRun > 0
	m.mu.Unlock()
	defer func() {
		cancel()
		m.mu.Lock()
		dr0.polling = false
		dr0.cancel = nil
		m.mu.Unlock()
	}()
	res, err := pollDevice(pctx, d.Endpoint(), d.Credentials(), request{
		ports: due, all: d.activePorts(), lastUp: up, failing: failing,
		check: named.IsZero() || len(gone) > 0 && now.Sub(named) >= goneRecheck, gone: gone,
	}, m.timeout)
	ports := res.ports

	var alerts []rules.Alert
	m.mu.Lock()
	d, same = m.current(d)
	if !same {
		m.mu.Unlock()
		return
	}
	if !d.Enabled || len(d.activePorts()) == 0 {
		// Every port was paused while this poll was in flight: its result
		// must not alert or revive the state Save just cleared.
		m.mu.Unlock()
		return
	}
	dr := m.runtime(d.ID)
	dr.lastPoll = now
	if err != nil {
		if silent(err) {
			err = errNoAnswer
		}
		dr.lastError = err.Error()
		for _, pr := range dr.ports {
			pr.unknown()
		}
		if d.failed(dr, now) && d.AlertUnreachable && !dr.downAlerting {
			dr.downAlerting = true
			alerts = append(alerts, rules.Alert{
				Time:     now,
				Rule:     RuleUnreachable,
				Severity: "warning",
				Level:    "warning",
				Key:      d.snmpKey(),
				Source:   "traffic",
				Host:     d.Name,
				Addr:     d.Addr,
				Count:    dr.failRun,
				Window:   lasted(dr.failSince, now),
				Message:  fmt.Sprintf("%s (%s): %d consecutive SNMP polls failed: %s", d.Name, d.Addr, dr.failRun, err.Error()),
			})
		}
		m.mu.Unlock()
		if m.OnAlert != nil {
			for _, a := range alerts {
				m.OnAlert(a)
			}
		}
		return
	}
	dr.lastError = ""
	dr.failRun, dr.retry = 0, 0
	if dr.read == nil {
		dr.read = map[int]time.Time{}
	}
	for _, p := range due {
		dr.read[p.Index] = now
	}
	if dr.downAlerting {
		dr.downAlerting = false
		alerts = append(alerts, rules.Alert{
			Time:      now,
			Rule:      RuleUnreachable,
			Severity:  "info",
			Level:     "info",
			Key:       d.snmpKey(),
			Source:    "traffic",
			Host:      d.Name,
			Addr:      d.Addr,
			Recovered: true,
			Message:   fmt.Sprintf("%s (%s): SNMP polling has recovered", d.Name, d.Addr),
		})
	}
	if res.restarted {
		for _, pr := range dr.ports { // the counters began at zero: the first reading only sets the start
			pr.hasLastIn, pr.hasLastOut = false, false
		}
	}
	dr.uptime = res.uptime
	if res.named {
		dr.named, dr.gone = now, nil
	}
	if res.index != nil { // read under numbers that no longer hold: poll again under the right ones
		m.mu.Unlock()
		gone := m.renumber(d.ID, res.index)
		m.mu.Lock()
		dr.gone, dr.due, dr.read = gone, len(gone) == 0, map[int]time.Time{}
		if len(gone) > 0 {
			for idx := range dr.ports {
				dr.read[idx] = now
			}
			for idx := range gone {
				dr.read[idx] = now
			}
		}
		d, _ = m.current(d)
		for _, pr := range dr.ports {
			pr.hasLastIn, pr.hasLastOut = false, false
		}
		ports = nil
	}
	if len(dr.gone) > 0 {
		dr.lastError = goneText(dr.gone)
	}
	alerts = append(alerts, m.ingestLocked(d, dr, ports, now)...)
	dr.next = d.nextRead(dr, now)
	m.mu.Unlock()

	if m.OnAlert != nil {
		for _, a := range alerts {
			m.OnAlert(a)
		}
	}
}

// current returns the device as configured now, and whether it is still the same switch. The caller holds mu.
func (m *Monitor) current(d DeviceConfig) (DeviceConfig, bool) {
	for _, cur := range m.devices {
		if cur.ID == d.ID && cur.Endpoint() == d.Endpoint() && cur.Credentials() == d.Credentials() {
			return cur, true
		}
	}
	return d, false
}

func deltaMbps(prev, cur uint64, counter64 bool, dt float64) (float64, bool) {
	if dt <= 0 {
		return 0, false
	}
	var diff uint64
	if cur >= prev {
		diff = cur - prev
	} else if !counter64 && prev <= math.MaxUint32 && cur <= math.MaxUint32 {
		diff = (uint64(math.MaxUint32) - prev) + cur + 1
	} else {
		// Counter reset (device reboot) — skip this sample.
		return 0, false
	}
	mbps := float64(diff) * 8.0 / dt / 1_000_000.0
	if mbps < 0 || math.IsNaN(mbps) || math.IsInf(mbps, 0) {
		return 0, false
	}
	return math.Round(mbps*100) / 100, true
}

// plausible rejects the rate of a counter that went back when the port cannot carry that much: it did
// not pass its end, it was reset. Read as a wrap, that is a surge of up to 34 Gbit in one interval.
func plausible(prev, cur uint64, mbps float64, speed int64) bool {
	return cur >= prev || speed <= 0 || mbps <= float64(speed)*1.1
}

func median(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	cp := make([]float64, len(xs))
	copy(cp, xs)
	sort.Float64s(cp)
	n := len(cp)
	if n%2 == 1 {
		return cp[n/2]
	}
	return (cp[n/2-1] + cp[n/2]) / 2
}

const (
	baselineWindow = 10
	minBaselinePts = 3
	// levelShift is how long traffic has to stay at another level until that is what is normal. Without an
	// end, a port whose traffic changed for good would be alerting forever and never report anything again.
	levelShift = 24 * time.Hour
)

func (m *Monitor) ingestLocked(d DeviceConfig, dr *deviceRuntime, ports []PortInfo, now time.Time) []rules.Alert {
	byIdx := make(map[int]PortInfo, len(ports))
	for _, p := range ports {
		byIdx[p.Index] = p
	}
	var alerts []rules.Alert
	for _, rule := range d.Ports {
		if !rule.Enabled || rule.Paused {
			continue // paused mid-poll: no runtime state, no alerts
		}
		info, ok := byIdx[rule.Index]
		if !ok || dr.gone[rule.Index] != "" {
			continue
		}
		pr := dr.ports[rule.Index]
		if pr == nil {
			pr = &portRuntime{}
			dr.ports[rule.Index] = pr
		}
		pr.status.Index = info.Index
		pr.status.Name = info.Name
		pr.status.Alias = info.Alias
		pr.status.OperStatus = info.OperStatus
		pr.status.SpeedMbps = info.SpeedMbps
		updated := now.UTC()
		pr.status.UpdatedAt = &updated
		pr.status.NoIn = info.NoIn
		pr.status.NoOut = info.NoOut
		if a := evalLink(d, rule, info, pr, now); a != nil {
			alerts = append(alerts, *a)
		}
		if info.NoIn {
			pr.status.HasIn = false
		}
		if info.NoOut {
			pr.status.HasOut = false
		}

		if !info.NoIn {
			inC64 := info.InCounter64 || info.Counter64
			if !pr.hasLastIn {
				pr.lastInTime, pr.inMoved = now, now
				pr.lastIn = info.InOctets
				pr.hasLastIn = true
			} else if pr.lastIn != info.InOctets || pr.stands(info, &pr.in, pr.inMoved, now) {
				if pr.lastIn != info.InOctets {
					pr.inMoved = now
				}
				dt := now.Sub(pr.lastInTime).Seconds()
				inRate, inOK := deltaMbps(pr.lastIn, info.InOctets, inC64, dt)
				inOK = inOK && plausible(pr.lastIn, info.InOctets, inRate, info.SpeedMbps)
				pr.lastInTime = now
				pr.lastIn = info.InOctets
				if inOK {
					if a := evalDirection(d, rule, info, "inbound", &pr.in, inRate, now); a != nil {
						alerts = append(alerts, *a)
					}
					pr.status.InMbps = inRate
					pr.status.HasIn = true
					pr.status.BaseIn = pr.in.lastBase
					pr.status.InState = pr.in.alerting
				}
			}
		}
		if !info.NoOut {
			outC64 := info.OutCounter64 || info.Counter64
			if !pr.hasLastOut {
				pr.lastOutTime, pr.outMoved = now, now
				pr.lastOut = info.OutOctets
				pr.hasLastOut = true
			} else if pr.lastOut != info.OutOctets || pr.stands(info, &pr.out, pr.outMoved, now) {
				if pr.lastOut != info.OutOctets {
					pr.outMoved = now
				}
				dt := now.Sub(pr.lastOutTime).Seconds()
				outRate, outOK := deltaMbps(pr.lastOut, info.OutOctets, outC64, dt)
				outOK = outOK && plausible(pr.lastOut, info.OutOctets, outRate, info.SpeedMbps)
				pr.lastOutTime = now
				pr.lastOut = info.OutOctets
				if outOK {
					if a := evalDirection(d, rule, info, "outbound", &pr.out, outRate, now); a != nil {
						alerts = append(alerts, *a)
					}
					pr.status.OutMbps = outRate
					pr.status.HasOut = true
					pr.status.BaseOut = pr.out.lastBase
					pr.status.OutState = pr.out.alerting
				}
			}
		}
	}
	return alerts
}

// stands reports whether a counter that has not changed may be taken for no traffic.
func (pr *portRuntime) stands(info PortInfo, st *dirState, moved, now time.Time) bool {
	idle := len(st.samples) >= minBaselinePts && st.lastBase == 0
	return idle || info.OperStatus > 1 || now.Sub(moved) >= stillFor
}

func evalDirection(d DeviceConfig, rule PortRule, info PortInfo, dir string, st *dirState, cur float64, now time.Time) *rules.Alert {
	st.lastRate = cur
	before := st.at
	st.at = now
	// A reading at the quick pace covers little time. It confirms what the one before showed, but it neither
	// says what is normal nor ends an alert by itself.
	full := now.Sub(before) >= d.every(rule)/2
	if len(st.samples) < minBaselinePts {
		st.samples = append(st.samples, cur)
		st.lastBase = math.Round(median(st.samples)*100) / 100
		return nil
	}
	base := math.Round(median(st.samples)*100) / 100
	st.lastBase = base

	minMbps := rule.MinMbps
	upPct := rule.UpPct
	downPct := rule.DownPct
	absUp := rule.AbsUp
	absDown := rule.AbsDown

	delta := cur - base
	aboveFloor := cur >= minMbps || base >= minMbps
	var isSpike, isDrop bool
	var hitUp, hitDown []string
	var pct float64
	if aboveFloor {
		if base > 0 {
			pct = delta / base * 100
		} else if cur >= minMbps && minMbps > 0 {
			pct = 100
		}
		if upPct > 0 && pct >= upPct {
			isSpike = true
			hitUp = append(hitUp, fmt.Sprintf("ratio +%.0f%%", upPct))
		}
		if absUp > 0 && delta >= absUp {
			isSpike = true
			hitUp = append(hitUp, fmt.Sprintf("absolute +%.1f Mbps", absUp))
		}
		if downPct > 0 && pct <= -downPct {
			isDrop = true
			hitDown = append(hitDown, fmt.Sprintf("ratio -%.0f%%", downPct))
		}
		if absDown > 0 && delta <= -absDown {
			isDrop = true
			hitDown = append(hitDown, fmt.Sprintf("absolute -%.1f Mbps", absDown))
		}
	}

	if st.upRun+st.downRun == 0 {
		st.from = before
	}
	if isSpike {
		st.upRun++
		st.downRun = 0
	} else if isDrop {
		st.downRun++
		st.upRun = 0
	} else {
		st.upRun = 0
		st.downRun = 0
		// Only record normal samples into the rolling baseline so spikes don't poison it.
		if full {
			st.samples = append(st.samples, cur)
		}
		if len(st.samples) > baselineWindow {
			st.samples = st.samples[len(st.samples)-baselineWindow:]
		}
	}

	portLabel := info.Name
	if info.Alias != "" {
		portLabel = fmt.Sprintf("%s (%s)", info.Name, info.Alias)
	}
	if rule.Tag != "" {
		portLabel = fmt.Sprintf("%s [%s]", portLabel, rule.Tag)
	}
	var attrs []string
	if rule.Tag != "" {
		attrs = append(attrs, "tag: "+rule.Tag)
	}
	if info.Alias != "" {
		attrs = append(attrs, "description: "+info.Alias)
	}
	attrs = append(attrs, "source: SNMP counter poll", "polled at: "+now.UTC().Format(time.RFC3339))
	if info.SpeedMbps > 0 {
		attrs = append(attrs, fmt.Sprintf("speed: %d Mbps", info.SpeedMbps))
	}
	key := d.portKey(rule.Name, dir)

	if st.alerting == "" {
		if st.upRun >= d.Confirm {
			st.alerting, st.since, st.recent, st.okRun = "spike", now, nil, 0
			return &rules.Alert{
				Time:     now,
				Rule:     RuleSurge,
				Severity: "warning",
				Level:    "warning",
				Key:      key,
				Source:   "traffic",
				Host:     d.Name,
				Addr:     d.Addr,
				Count:    st.upRun,
				Window:   lasted(st.from, now),
				Message:  fmt.Sprintf("%s %s %s traffic surge: baseline %.2f → current %.2f Mbps (%+.2f Mbps / %+.1f%%, matched: %s, floor %.2f Mbps)", d.Name, portLabel, dir, base, cur, delta, pct, strings.Join(hitUp, ", "), minMbps),
				Details:  attrs,
			}
		}
		if st.downRun >= d.Confirm {
			st.alerting, st.since, st.recent, st.okRun = "drop", now, nil, 0
			return &rules.Alert{
				Time:     now,
				Rule:     RuleDrop,
				Severity: "warning",
				Level:    "warning",
				Key:      key,
				Source:   "traffic",
				Host:     d.Name,
				Addr:     d.Addr,
				Count:    st.downRun,
				Window:   lasted(st.from, now),
				Message:  fmt.Sprintf("%s %s %s traffic drop: baseline %.2f → current %.2f Mbps (%+.2f Mbps / %+.1f%%, matched: %s, floor %.2f Mbps)", d.Name, portLabel, dir, base, cur, delta, pct, strings.Join(hitDown, ", "), minMbps),
				Details:  attrs,
			}
		}
		return nil
	}
	if st.since.IsZero() {
		st.since = now
	}
	if full {
		st.recent = append(st.recent, cur)
		st.recent = st.recent[max(0, len(st.recent)-baselineWindow):]
	}
	settled := now.Sub(st.since) >= levelShift && len(st.recent) == baselineWindow
	over := !isSpike && !isDrop || isSpike != (st.alerting == "spike")
	if !over {
		st.okRun = 0
	} else if st.okRun++; !full && st.okRun < d.Confirm {
		over = false
	}
	if over || settled {
		label := trafficRule(st.alerting)
		st.alerting = ""
		msg := fmt.Sprintf("%s %s %s traffic recovered: baseline %.2f → current %.2f Mbps (%+.2f Mbps)", d.Name, portLabel, dir, base, cur, delta)
		if !over {
			st.samples, st.upRun, st.downRun = st.recent, 0, 0
			st.lastBase = math.Round(median(st.samples)*100) / 100
			msg = fmt.Sprintf("%s %s %s traffic has stayed at its new level for %d hours: %.2f Mbps is the baseline from now on, it was %.2f Mbps", d.Name, portLabel, dir, int(levelShift.Hours()), st.lastBase, base)
		}
		return &rules.Alert{
			Time:      now,
			Rule:      label,
			Severity:  "info",
			Level:     "info",
			Key:       key,
			Source:    "traffic",
			Host:      d.Name,
			Addr:      d.Addr,
			Recovered: true,
			Message:   msg,
			Details:   attrs,
		}
	}
	return nil
}

// operUnknown is what a device answers when it cannot tell whether a port is up, as for some tunnels.
const operUnknown = 4

// evalLink alerts on link down after Confirm consecutive down polls
// and on recovery when the link returns. OperStatus 0 means the
// device returned nothing for this port: neither down nor recovery.
func evalLink(d DeviceConfig, rule PortRule, info PortInfo, pr *portRuntime, now time.Time) *rules.Alert {
	if info.OperStatus == 0 || info.OperStatus == operUnknown {
		return nil
	}
	portLabel := info.Name
	if info.Alias != "" {
		portLabel = fmt.Sprintf("%s (%s)", info.Name, info.Alias)
	}
	if rule.Tag != "" {
		portLabel = fmt.Sprintf("%s [%s]", portLabel, rule.Tag)
	}
	var attrs []string
	if rule.Tag != "" {
		attrs = append(attrs, "tag: "+rule.Tag)
	}
	if info.Alias != "" {
		attrs = append(attrs, "description: "+info.Alias)
	}
	attrs = append(attrs, "source: SNMP operStatus poll", "polled at: "+now.UTC().Format(time.RFC3339), fmt.Sprintf("operStatus: %d", info.OperStatus))
	key := d.portKey(rule.Name, "link")
	before := pr.linkAt
	pr.linkAt = now
	if info.OperStatus == 1 {
		pr.downRun = 0
		pr.upRun++
		if pr.downAlerting && (pr.upRun >= d.Confirm || now.Sub(before) >= d.every(rule)/2) {
			pr.downAlerting = false
			return &rules.Alert{
				Time:      now,
				Rule:      RuleLink,
				Severity:  "info",
				Level:     "info",
				Key:       key,
				Source:    "traffic",
				Host:      d.Name,
				Addr:      d.Addr,
				Recovered: true,
				Message:   fmt.Sprintf("%s %s link is up again", d.Name, portLabel),
				Details:   attrs,
			}
		}
		return nil
	}
	if pr.downRun == 0 {
		pr.downFrom = before
	}
	pr.downRun++
	pr.upRun = 0
	if !pr.downAlerting && pr.downRun >= d.Confirm {
		pr.downAlerting, pr.downSince = true, now
		return &rules.Alert{
			Time:     now,
			Rule:     RuleLink,
			Severity: "warning",
			Level:    "warning",
			Key:      key,
			Source:   "traffic",
			Host:     d.Name,
			Addr:     d.Addr,
			Count:    pr.downRun,
			Window:   lasted(pr.downFrom, now),
			Message:  fmt.Sprintf("%s %s link is down", d.Name, portLabel),
			Details:  attrs,
		}
	}
	return nil
}
