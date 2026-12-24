package portmon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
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
	MinMbps float64 `json:"min_mbps"`      // floor: only fire when current or baseline rate >= this
	UpPct   float64 `json:"up_pct"`        // spike percent, 0 = off
	DownPct float64 `json:"down_pct"`      // drop percent, 0 = off
	AbsUp   float64 `json:"abs_up_mbps"`   // spike absolute Mbps, 0 = off
	AbsDown float64 `json:"abs_down_mbps"` // drop absolute Mbps, 0 = off
	// MatchMode is "" (inherit the device default), "any" (ratio OR
	// absolute), or "all" (every enabled ratio and absolute threshold).
	MatchMode  string `json:"match_mode,omitempty"`
	SpeedMbps  int64  `json:"speed_mbps,omitempty"`
	OperStatus int    `json:"oper_status,omitempty"`
}

// DeviceConfig is one SNMP switch (v2c by default, or v3 USM) configured
// for port traffic spike/drop monitoring.
type DeviceConfig struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	Addr           string  `json:"addr"`           // switch IP or host; the UDP port is Port
	Port           int     `json:"port,omitempty"` // SNMP UDP port, 0 = 161
	Community      string  `json:"community"`
	SNMPVersion    string  `json:"snmp_version,omitempty"` // "v2c" (default) or "v3"
	V3User         string  `json:"v3_user,omitempty"`
	V3AuthProto    string  `json:"v3_auth_proto,omitempty"`
	V3AuthPass     string  `json:"v3_auth_pass,omitempty"`
	V3PrivProto    string  `json:"v3_priv_proto,omitempty"`
	V3PrivPass     string  `json:"v3_priv_pass,omitempty"`
	Enabled        bool    `json:"enabled"`
	IntervalSec    int     `json:"interval_sec"`
	Confirm        int     `json:"confirm"`
	DefaultMin     float64 `json:"default_min_mbps"`
	DefaultUp      float64 `json:"default_up_pct"`
	DefaultDown    float64 `json:"default_down_pct"`
	DefaultAbsUp   float64 `json:"default_abs_up_mbps"`
	DefaultAbsDown float64 `json:"default_abs_down_mbps"`
	// DefaultMatchMode is "any" (ratio OR absolute, also the empty
	// value) or "all" (every enabled ratio and absolute threshold).
	DefaultMatchMode string `json:"default_match_mode,omitempty"`
	// DescFilter limits alerting by port description (ifAlias): ""
	// (all ports, the default), "described" (only ports with a
	// description), or "keyword" (description contains one of
	// DescKeywords). Ports outside the filter never alert, neither
	// traffic nor link down; they are still polled and shown.
	DescFilter string `json:"desc_filter,omitempty"`
	// DescKeywords is the comma-separated keyword list for the
	// "keyword" description filter, matched case-insensitively.
	DescKeywords string `json:"desc_keywords,omitempty"`
	// DropOnly suppresses traffic surge alerts; only traffic drop
	// and link down alert. The uplink preset sets it together with
	// a keyword filter, but nothing is on by default.
	DropOnly bool       `json:"drop_only,omitempty"`
	Ports    []PortRule `json:"ports"`
}

// Credentials returns the SNMP credentials for this device.
func (d DeviceConfig) Credentials() Credentials {
	c := Credentials{Version: d.SNMPVersion, Community: d.Community, User: d.V3User,
		AuthProto: d.V3AuthProto, AuthPass: d.V3AuthPass, PrivProto: d.V3PrivProto, PrivPass: d.V3PrivPass}
	c.normalize()
	return c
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
	OperStatus int        `json:"oper_status"`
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
	UpdatedAt  *time.Time `json:"updated_at,omitempty"` // nil until first sample; a zero time.Time would still marshal
}

// DeviceStatus merges masked device configuration with runtime status.
type DeviceStatus struct {
	DeviceConfig
	HasCommunity bool         `json:"has_community"`
	HasV3Auth    bool         `json:"has_v3_auth,omitempty"`
	HasV3Priv    bool         `json:"has_v3_priv,omitempty"`
	LastPoll     *time.Time   `json:"last_poll,omitempty"` // nil until first poll; a zero time.Time would still marshal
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
}

type portRuntime struct {
	downRun      int  // consecutive polls with the link down
	downAlerting bool // a link-down alert is outstanding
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
	lastPoll     time.Time // last selected-port poll; display only, never a scheduling flag
	due          bool      // config changed: poll on the next tick instead of waiting a full interval
	lastError    string
	polling      bool
	failRun      int
	downAlerting bool
	ports        map[int]*portRuntime
	cancel       context.CancelFunc // cancels the in-flight poll, if any
}

// Monitor runs periodic SNMP polling and emits spike/drop alerts via OnAlert.
type Monitor struct {
	path    string
	OnAlert func(rules.Alert)

	saveMu  sync.Mutex // serializes Save: concurrent double-submits share one tmp path
	boxMu   sync.Mutex
	box     *secret.Box // seals credentials on disk; loaded from secret.key beside the file
	ctx     context.Context
	mu      sync.Mutex
	devices []DeviceConfig
	rt      map[string]*deviceRuntime
}

// New creates a Monitor storing its configuration at path.
func New(path string) *Monitor {
	return &Monitor{
		path: path,
		rt:   map[string]*deviceRuntime{},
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
	box, err := m.sealer()
	if err != nil {
		return err
	}
	plain := false
	for i := range devs {
		if err := credentials(&devs[i], func(v string) (string, error) {
			plain = plain || (v != "" && !secret.Sealed(v))
			return box.Open(v)
		}); err != nil {
			return fmt.Errorf("SNMP credentials of switch %s: %w", devs[i].Addr, err)
		}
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
	if d.IntervalSec < 10 {
		d.IntervalSec = 60
	}
	if d.IntervalSec > 3600 {
		d.IntervalSec = 3600
	}
	if d.Confirm < 1 {
		d.Confirm = 2
	}
	if d.Confirm > 20 {
		d.Confirm = 20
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
		d.Ports[i].MatchMode = normalizeMatchMode(d.Ports[i].MatchMode)
	}
	d.DefaultMatchMode = normalizeMatchMode(d.DefaultMatchMode)
	d.DescFilter = normalizeDescFilter(d.DescFilter)
	d.DescKeywords = normalizeDescKeywords(d.DescKeywords)
}

// normalizeDescFilter canonicalizes a description filter. "all" folds
// into "" so the default stays absent from saved config. Unknown
// values are lower-cased and left for validateDevices to reject.
func normalizeDescFilter(f string) string {
	f = strings.ToLower(strings.TrimSpace(f))
	if f == "all" {
		return ""
	}
	return f
}

func validDescFilter(f string) bool {
	switch strings.ToLower(strings.TrimSpace(f)) {
	case "", "all", "described", "keyword":
		return true
	}
	return false
}

// descKeywordList splits the stored keyword list on commas (half- and
// full-width) and semicolons, trimming blanks.
func descKeywordList(s string) []string {
	var out []string
	for _, kw := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == '，' || r == ';' || r == '；'
	}) {
		if kw = strings.TrimSpace(kw); kw != "" {
			out = append(out, kw)
		}
	}
	return out
}

func normalizeDescKeywords(s string) string {
	return strings.Join(descKeywordList(s), ", ")
}

// descFilterMatches reports whether a port with this description may
// alert under the device filter. The live ifAlias wins; the saved
// rule alias is the fallback when a poll returns none.
func descFilterMatches(d DeviceConfig, rule PortRule, info PortInfo) bool {
	alias := strings.TrimSpace(info.Alias)
	if alias == "" {
		alias = strings.TrimSpace(rule.Alias)
	}
	switch normalizeDescFilter(d.DescFilter) {
	case "described":
		return alias != ""
	case "keyword":
		low := strings.ToLower(alias)
		for _, kw := range descKeywordList(d.DescKeywords) {
			if strings.Contains(low, strings.ToLower(kw)) {
				return true
			}
		}
		return false
	}
	return true
}

// normalizeMatchMode canonicalizes a match mode. An explicit "any" is
// kept, not folded into "": on a port "" inherits the device default,
// so folding would make it impossible to override a device-wide "all".
// Unknown values are lower-cased and left for validateDevices to reject.
func normalizeMatchMode(m string) string {
	return strings.ToLower(strings.TrimSpace(m))
}

func validMatchMode(m string) bool {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case "", "any", "all":
		return true
	}
	return false
}

// matchAll reports whether the enabled ratio and absolute thresholds
// must all hit. A port mode wins over the device default.
func matchAll(d DeviceConfig, rule PortRule) bool {
	if rule.MatchMode != "" {
		return rule.MatchMode == "all"
	}
	return d.DefaultMatchMode == "all"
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
		if !validMatchMode(d.DefaultMatchMode) {
			return fmt.Errorf("invalid default_match_mode %q (must be any or all)", d.DefaultMatchMode)
		}
		if !validDescFilter(d.DescFilter) {
			return fmt.Errorf("invalid desc_filter %q (must be all, described or keyword)", d.DescFilter)
		}
		kws := descKeywordList(d.DescKeywords)
		if normalizeDescFilter(d.DescFilter) == "keyword" && len(kws) == 0 {
			return errors.New("desc_keywords is required when desc_filter is keyword")
		}
		if len(kws) > 32 {
			return errors.New("too many desc_keywords (at most 32)")
		}
		for _, kw := range kws {
			if len(kw) > 64 {
				return errors.New("a desc_keywords entry is too long (at most 64 characters)")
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
			for _, v := range []float64{pr.MinMbps, pr.UpPct, pr.DownPct, pr.AbsUp, pr.AbsDown} {
				if !finiteNonNeg(v) {
					return errors.New("invalid port threshold (must be a finite non-negative number)")
				}
			}
			if !validMatchMode(pr.MatchMode) {
				return fmt.Errorf("invalid match_mode %q on port %d (must be any or all)", pr.MatchMode, pr.Index)
			}
		}
	}
	return nil
}

// write persists devs atomically with every credential sealed; devs itself
// keeps the plaintext the poller uses. The caller holds saveMu.
func (m *Monitor) write(devs []DeviceConfig) error {
	box, err := m.sealer()
	if err != nil {
		return err
	}
	sealed := make([]DeviceConfig, len(devs))
	for i, d := range devs {
		_ = credentials(&d, func(v string) (string, error) { return box.Seal(v), nil }) // Seal cannot fail, so neither can this
		sealed[i] = d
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
			if pr.Enabled {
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
	// ports had just been polled.
	for _, dr := range m.rt {
		dr.due = true
	}
	ctx := m.ctx
	for id, dr := range m.rt {
		cur, ok := byID[id]
		prev := existing[id]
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
		keep := portKeep[id]
		for idx := range dr.ports {
			if !keep[idx] {
				delete(dr.ports, idx)
			}
		}
	}
	m.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	if ctx != nil {
		// Poll the selected ports now, not at the next 5s tick, so a
		// just-saved device shows a real last_poll right away.
		go m.tick(ctx, time.Now())
	}
	return nil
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
				lp := dr.lastPoll
				ds.LastPoll = &lp
			}
			ds.LastError = dr.lastError
			live := make([]PortStatus, 0, len(dr.ports))
			for _, pr := range dr.ports {
				live = append(live, pr.status)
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
		m.tick(ctx, time.Now())
		tk := time.NewTicker(5 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-tk.C:
				m.tick(ctx, now)
			}
		}
	}()
}

func (m *Monitor) tick(ctx context.Context, now time.Time) {
	m.mu.Lock()
	var due []DeviceConfig
	for _, d := range m.devices {
		if !d.Enabled {
			continue
		}
		dr := m.rt[d.ID]
		if dr == nil || dr.due || now.Sub(dr.lastPoll) >= time.Duration(d.IntervalSec)*time.Second {
			due = append(due, d)
		}
	}
	m.mu.Unlock()

	// Bounded parallelism: one slow switch must not delay the rest.
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, d := range due {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(d DeviceConfig) {
			defer wg.Done()
			defer func() { <-sem }()
			m.pollOne(ctx, d, now)
		}(d)
	}
	wg.Wait()
}

func (m *Monitor) pollOne(ctx context.Context, d DeviceConfig, now time.Time) {
	var enabled []PortRule
	for _, pr := range d.Ports {
		if pr.Enabled {
			enabled = append(enabled, pr)
		}
	}
	if len(enabled) == 0 {
		return
	}
	m.mu.Lock()
	dr0 := m.rt[d.ID]
	if dr0 == nil {
		dr0 = &deviceRuntime{ports: map[int]*portRuntime{}}
		m.rt[d.ID] = dr0
	}
	if dr0.polling {
		m.mu.Unlock()
		return
	}
	dr0.polling = true
	dr0.due = false
	dr0.lastPoll = now                                       // selected-port poll only; discovery never touches this
	pctx, cancel := context.WithTimeout(ctx, 60*time.Second) // 300 enabled ports = 20 batched GETs, more when the agent caps PDU size
	dr0.cancel = cancel                                      // Save cancels this when the device is deleted or repointed
	m.mu.Unlock()
	defer func() {
		cancel()
		m.mu.Lock()
		dr0.polling = false
		dr0.cancel = nil
		m.mu.Unlock()
	}()
	ports, err := PollPortsAuth(pctx, d.Endpoint(), d.Credentials(), enabled, 3*time.Second)

	var alerts []rules.Alert
	m.mu.Lock()
	stillExists := false
	for _, cur := range m.devices {
		if cur.ID == d.ID && cur.Endpoint() == d.Endpoint() && cur.Credentials() == d.Credentials() {
			d, stillExists = cur, true
			break
		}
	}
	if !stillExists {
		m.mu.Unlock()
		return
	}
	dr := m.rt[d.ID]
	if dr == nil {
		dr = &deviceRuntime{ports: map[int]*portRuntime{}}
		m.rt[d.ID] = dr
	}
	dr.lastPoll = now
	if err != nil {
		dr.lastError = err.Error()
		dr.failRun++
		if !dr.downAlerting && dr.failRun >= d.Confirm {
			dr.downAlerting = true
			alerts = append(alerts, rules.Alert{
				Time:     now,
				Rule:     "SNMP device unreachable",
				Severity: "warning",
				Level:    "warning",
				Key:      d.Name + "/snmp",
				Count:    dr.failRun,
				Window:   fmt.Sprintf("%ds×%d", d.IntervalSec, d.Confirm),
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
	dr.failRun = 0
	if dr.downAlerting {
		dr.downAlerting = false
		alerts = append(alerts, rules.Alert{
			Time:      now,
			Rule:      "SNMP device unreachable",
			Severity:  "info",
			Level:     "info",
			Key:       d.Name + "/snmp",
			Recovered: true,
			Message:   fmt.Sprintf("%s (%s): SNMP polling has recovered", d.Name, d.Addr),
		})
	}
	alerts = append(alerts, m.ingestLocked(d, dr, ports, now)...)
	m.mu.Unlock()

	if m.OnAlert != nil {
		for _, a := range alerts {
			m.OnAlert(a)
		}
	}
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
)

func (m *Monitor) ingestLocked(d DeviceConfig, dr *deviceRuntime, ports []PortInfo, now time.Time) []rules.Alert {
	byIdx := make(map[int]PortInfo, len(ports))
	for _, p := range ports {
		byIdx[p.Index] = p
	}
	var alerts []rules.Alert
	for _, rule := range d.Ports {
		if !rule.Enabled {
			continue
		}
		info, ok := byIdx[rule.Index]
		if !ok {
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
		updated := now
		pr.status.UpdatedAt = &updated
		pr.status.NoIn = info.NoIn
		pr.status.NoOut = info.NoOut
		// Description filter: a port outside it never alerts. Clear
		// any outstanding alert state silently (no recovery notice
		// for an alert the operator just filtered away) and keep
		// sampling below so baselines stay fresh.
		alertOK := descFilterMatches(d, rule, info)
		if !alertOK {
			pr.in.alerting, pr.out.alerting = "", ""
			pr.in.upRun, pr.in.downRun, pr.out.upRun, pr.out.downRun = 0, 0, 0, 0
			pr.downRun, pr.downAlerting = 0, false
		} else if a := evalLink(d, rule, info, pr, now); a != nil {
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
				pr.lastInTime = now
				pr.lastIn = info.InOctets
				pr.hasLastIn = true
			} else {
				dt := now.Sub(pr.lastInTime).Seconds()
				inRate, inOK := deltaMbps(pr.lastIn, info.InOctets, inC64, dt)
				pr.lastInTime = now
				pr.lastIn = info.InOctets
				if inOK {
					if alertOK {
						if a := evalDirection(d, rule, info, "inbound", &pr.in, inRate, now); a != nil {
							alerts = append(alerts, *a)
						}
					} else {
						recordSample(&pr.in, inRate)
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
				pr.lastOutTime = now
				pr.lastOut = info.OutOctets
				pr.hasLastOut = true
			} else {
				dt := now.Sub(pr.lastOutTime).Seconds()
				outRate, outOK := deltaMbps(pr.lastOut, info.OutOctets, outC64, dt)
				pr.lastOutTime = now
				pr.lastOut = info.OutOctets
				if outOK {
					if alertOK {
						if a := evalDirection(d, rule, info, "outbound", &pr.out, outRate, now); a != nil {
							alerts = append(alerts, *a)
						}
					} else {
						recordSample(&pr.out, outRate)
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

func evalDirection(d DeviceConfig, rule PortRule, info PortInfo, dir string, st *dirState, cur float64, now time.Time) *rules.Alert {
	st.lastRate = cur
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
		upPctHit := upPct > 0 && pct >= upPct
		absUpHit := absUp > 0 && delta >= absUp
		if upPctHit {
			hitUp = append(hitUp, fmt.Sprintf("ratio +%.0f%%", upPct))
		}
		if absUpHit {
			hitUp = append(hitUp, fmt.Sprintf("absolute +%.1f Mbps", absUp))
		}
		if matchAll(d, rule) {
			// Every enabled threshold must hit; with only one enabled
			// this degenerates to that threshold alone.
			isSpike = (upPct > 0 || absUp > 0) && (upPct <= 0 || upPctHit) && (absUp <= 0 || absUpHit)
		} else {
			isSpike = upPctHit || absUpHit
		}
		if d.DropOnly {
			isSpike = false // drop-and-down-only rule: surges never alert
		}
		if !isSpike {
			hitUp = nil
		}
		downPctHit := downPct > 0 && pct <= -downPct
		absDownHit := absDown > 0 && delta <= -absDown
		if downPctHit {
			hitDown = append(hitDown, fmt.Sprintf("ratio -%.0f%%", downPct))
		}
		if absDownHit {
			hitDown = append(hitDown, fmt.Sprintf("absolute -%.1f Mbps", absDown))
		}
		if matchAll(d, rule) {
			isDrop = (downPct > 0 || absDown > 0) && (downPct <= 0 || downPctHit) && (absDown <= 0 || absDownHit)
		} else {
			isDrop = downPctHit || absDownHit
		}
		if !isDrop {
			hitDown = nil
		}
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
		st.samples = append(st.samples, cur)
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
	if info.SpeedMbps > 0 {
		attrs = append(attrs, fmt.Sprintf("speed: %d Mbps", info.SpeedMbps))
	}
	key := fmt.Sprintf("%s/%s/%s", d.Name, info.Name, dir)

	if st.alerting == "" {
		if st.upRun >= d.Confirm {
			st.alerting = "spike"
			return &rules.Alert{
				Time:     now,
				Rule:     "Port traffic surge",
				Severity: "warning",
				Level:    "warning",
				Key:      key,
				Source:   "traffic",
				Host:     d.Name,
				Addr:     d.Addr,
				Count:    st.upRun,
				Window:   fmt.Sprintf("%ds×%d", d.IntervalSec, d.Confirm),
				Message:  fmt.Sprintf("%s %s %s traffic surge: baseline %.2f → current %.2f Mbps (%+.2f Mbps / %+.1f%%, matched: %s, floor %.2f Mbps)", d.Name, portLabel, dir, base, cur, delta, pct, strings.Join(hitUp, ", "), minMbps),
				Details:  attrs,
			}
		}
		if st.downRun >= d.Confirm {
			st.alerting = "drop"
			return &rules.Alert{
				Time:     now,
				Rule:     "Port traffic drop",
				Severity: "warning",
				Level:    "warning",
				Key:      key,
				Source:   "traffic",
				Host:     d.Name,
				Addr:     d.Addr,
				Count:    st.downRun,
				Window:   fmt.Sprintf("%ds×%d", d.IntervalSec, d.Confirm),
				Message:  fmt.Sprintf("%s %s %s traffic drop: baseline %.2f → current %.2f Mbps (%+.2f Mbps / %+.1f%%, matched: %s, floor %.2f Mbps)", d.Name, portLabel, dir, base, cur, delta, pct, strings.Join(hitDown, ", "), minMbps),
				Details:  attrs,
			}
		}
	} else if !isSpike && !isDrop {
		prev := st.alerting
		st.alerting = ""
		label := "Port traffic surge"
		if prev == "drop" {
			label = "Port traffic drop"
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
			Message:   fmt.Sprintf("%s %s %s traffic recovered: baseline %.2f → current %.2f Mbps (%+.2f Mbps)", d.Name, portLabel, dir, base, cur, delta),
			Details:   attrs,
		}
	}
	return nil
}

// recordSample keeps a filtered-out port's baseline fresh without
// alerting, so it is ready if the filter later lets it through.
func recordSample(st *dirState, cur float64) {
	st.lastRate = cur
	st.samples = append(st.samples, cur)
	if len(st.samples) > baselineWindow {
		st.samples = st.samples[len(st.samples)-baselineWindow:]
	}
	st.lastBase = math.Round(median(st.samples)*100) / 100
}

// evalLink alerts on link down after Confirm consecutive down polls
// and on recovery when the link returns. OperStatus 0 means the
// device returned nothing for this port: neither down nor recovery.
func evalLink(d DeviceConfig, rule PortRule, info PortInfo, pr *portRuntime, now time.Time) *rules.Alert {
	if info.OperStatus == 0 {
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
	key := fmt.Sprintf("%s/%s/link", d.Name, info.Name)
	if info.OperStatus == 1 {
		pr.downRun = 0
		if pr.downAlerting {
			pr.downAlerting = false
			return &rules.Alert{
				Time:      now,
				Rule:      "Port link down",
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
	pr.downRun++
	if !pr.downAlerting && pr.downRun >= d.Confirm {
		pr.downAlerting = true
		return &rules.Alert{
			Time:     now,
			Rule:     "Port link down",
			Severity: "warning",
			Level:    "warning",
			Key:      key,
			Source:   "traffic",
			Host:     d.Name,
			Addr:     d.Addr,
			Count:    pr.downRun,
			Window:   fmt.Sprintf("%ds×%d", d.IntervalSec, d.Confirm),
			Message:  fmt.Sprintf("%s %s link is down", d.Name, portLabel),
			Details:  attrs,
		}
	}
	return nil
}
