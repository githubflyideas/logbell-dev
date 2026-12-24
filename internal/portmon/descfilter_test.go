package portmon

import (
	"strings"
	"testing"
	"time"
)

func TestDescFilterMatches(t *testing.T) {
	rule := PortRule{Index: 1, Enabled: true}
	cases := []struct {
		name   string
		filter string
		kws    string
		alias  string
		saved  string
		want   bool
	}{
		{"default all, no description", "", "", "", "", true},
		{"explicit all, no description", "all", "", "", "", true},
		{"described with description", "described", "", "to-core", "", true},
		{"described without description", "described", "", "", "", false},
		{"described blank description", "described", "", "  ", "", false},
		{"keyword hit", "keyword", "uplink, core, trunk", "UPLINK-to-agg", "", true},
		{"keyword case-insensitive", "keyword", "Core", "core-sw", "", true},
		{"keyword miss", "keyword", "uplink, core, trunk", "user-pc", "", false},
		{"keyword no description", "keyword", "uplink", "", "", false},
		{"saved alias fallback", "keyword", "uplink", "", "uplink-1", true},
		{"full-width comma list", "keyword", "uplink，core", "to-core", "", true},
	}
	for _, c := range cases {
		d := DeviceConfig{DescFilter: c.filter, DescKeywords: c.kws}
		r := rule
		r.Alias = c.saved
		if got := descFilterMatches(d, r, PortInfo{Index: 1, Alias: c.alias}); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestDescFilterValidate(t *testing.T) {
	base := DeviceConfig{Name: "sw", Addr: "10.0.0.1"}
	for _, c := range []struct {
		name string
		d    DeviceConfig
		ok   bool
	}{
		{"default", base, true},
		{"described", DeviceConfig{Name: "sw", Addr: "10.0.0.1", DescFilter: "described"}, true},
		{"keyword with list", DeviceConfig{Name: "sw", Addr: "10.0.0.1", DescFilter: "keyword", DescKeywords: "uplink, core"}, true},
		{"keyword without list", DeviceConfig{Name: "sw", Addr: "10.0.0.1", DescFilter: "keyword"}, false},
		{"unknown filter", DeviceConfig{Name: "sw", Addr: "10.0.0.1", DescFilter: "tagged"}, false},
		{"keyword too long", DeviceConfig{Name: "sw", Addr: "10.0.0.1", DescFilter: "keyword", DescKeywords: strings.Repeat("x", 65)}, false},
	} {
		err := validateDevices([]DeviceConfig{c.d})
		if c.ok && err != nil {
			t.Errorf("%s: unexpected error %v", c.name, err)
		}
		if !c.ok && err == nil {
			t.Errorf("%s: want error, got nil", c.name)
		}
	}
	d := DeviceConfig{DescFilter: " ALL ", DescKeywords: " uplink ,core， trunk "}
	normalizeDevice(&d)
	if d.DescFilter != "" || d.DescKeywords != "uplink, core, trunk" {
		t.Errorf("normalize: got %q / %q", d.DescFilter, d.DescKeywords)
	}
}

// ingestSeq feeds one port through ingestLocked: first a flat baseline,
// then the given rates and oper statuses, collecting every alert.
func ingestSeq(d DeviceConfig, alias string, steps []struct {
	mbps float64
	oper int
}) []string {
	m := New("")
	dr := &deviceRuntime{ports: map[int]*portRuntime{}}
	t0 := time.Unix(1_700_000_000, 0)
	var oct uint64
	var msgs []string
	feed := func(sec int, mbps float64, oper int) {
		oct += uint64(mbps * 1_000_000 / 8 * 60)
		for _, a := range m.ingestLocked(d, dr, []PortInfo{{
			Index: 1, Name: "Gi1/0/1", Alias: alias, OperStatus: oper,
			InOctets: oct, OutOctets: oct, Counter64: true,
		}}, t0.Add(time.Duration(sec)*time.Second)) {
			msgs = append(msgs, a.Rule+": "+a.Message)
		}
	}
	for i := 0; i < 5; i++ {
		feed(i*60, 100, 1)
	}
	for i, st := range steps {
		feed((5+i)*60, st.mbps, st.oper)
	}
	return msgs
}

func descDevice(filter, kws string, dropOnly bool) DeviceConfig {
	return DeviceConfig{
		Name: "sw", Addr: "10.0.0.1", IntervalSec: 60, Confirm: 1,
		DescFilter: filter, DescKeywords: kws, DropOnly: dropOnly,
		Ports: []PortRule{{Index: 1, Name: "Gi1/0/1", Enabled: true,
			MinMbps: 1, UpPct: 50, DownPct: 50, AbsUp: 10, AbsDown: 10}},
	}
}

func TestDescFilterGatesTrafficAndLink(t *testing.T) {
	surge := []struct {
		mbps float64
		oper int
	}{{300, 1}}
	drop := []struct {
		mbps float64
		oper int
	}{{10, 1}}
	down := []struct {
		mbps float64
		oper int
	}{{100, 2}}

	// Filtered out: surge, drop and link down all stay silent.
	for name, steps := range map[string][]struct {
		mbps float64
		oper int
	}{"surge": surge, "drop": drop, "down": down} {
		if got := ingestSeq(descDevice("keyword", "uplink, core, trunk", false), "user-pc", steps); len(got) != 0 {
			t.Errorf("filtered %s: want no alerts, got %v", name, got)
		}
		if got := ingestSeq(descDevice("described", "", false), "", steps); len(got) != 0 {
			t.Errorf("undescribed %s: want no alerts, got %v", name, got)
		}
	}
	// Default (all): everything alerts, nothing is pre-selected.
	if got := ingestSeq(descDevice("", "", false), "", surge); len(got) == 0 {
		t.Error("default surge: want alert")
	}
	if got := ingestSeq(descDevice("", "", false), "", down); len(got) == 0 || !strings.Contains(got[0], "link is down") {
		t.Errorf("default down: want link-down alert, got %v", got)
	}
	// Keyword hit: alerts flow.
	if got := ingestSeq(descDevice("keyword", "uplink", false), "uplink-agg", drop); len(got) == 0 {
		t.Error("keyword-hit drop: want alert")
	}
}

func TestUplinkPresetShape(t *testing.T) {
	// The preset the UI applies on click: keyword uplink/core/trunk
	// plus drop-only. Surge stays silent, drop and down alert.
	d := descDevice("keyword", "uplink, core, trunk", true)
	surge := []struct {
		mbps float64
		oper int
	}{{300, 1}}
	drop := []struct {
		mbps float64
		oper int
	}{{10, 1}}
	downUp := []struct {
		mbps float64
		oper int
	}{{100, 2}, {100, 1}}
	if got := ingestSeq(d, "core-uplink", surge); len(got) != 0 {
		t.Errorf("uplink surge: want silent, got %v", got)
	}
	if got := ingestSeq(d, "core-uplink", drop); len(got) == 0 {
		t.Error("uplink drop: want alert")
	}
	got := ingestSeq(d, "core-uplink", downUp)
	if len(got) != 2 || !strings.Contains(got[0], "link is down") || !strings.Contains(got[1], "up again") {
		t.Errorf("uplink down/up: want down then recovery, got %v", got)
	}
	if got := ingestSeq(d, "edge-pc", downUp); len(got) != 0 {
		t.Errorf("non-uplink down/up: want silent, got %v", got)
	}
}

func TestLinkDownConfirm(t *testing.T) {
	d := descDevice("", "", false)
	d.Confirm = 2
	one := []struct {
		mbps float64
		oper int
	}{{100, 2}, {100, 1}}
	if got := ingestSeq(d, "", one); len(got) != 0 {
		t.Errorf("single down poll with confirm=2: want silent, got %v", got)
	}
	two := []struct {
		mbps float64
		oper int
	}{{100, 2}, {100, 2}, {100, 2}}
	if got := ingestSeq(d, "", two); len(got) != 1 {
		t.Errorf("sustained down: want exactly one alert, got %v", got)
	}
}
