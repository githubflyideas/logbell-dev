package settings

import (
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

// Every template's sample log must really trigger its rule; every default rule must have a template description.
func TestTemplatesFireOnTheirSample(t *testing.T) {
	ts := Templates()
	if want := len(templateInfo) + len(vendorTemplates()); len(ts) != want {
		t.Fatalf("got %d templates, want %d: a default rule is missing its description", len(ts), want)
	}
	names := map[string]bool{}
	defaultOn := 0
	for _, tp := range ts {
		if tp.Desc == "" || tp.Group == "" {
			t.Errorf("%s missing description or group", tp.Rule.Name)
		}
		if tp.Summary == "" || tp.Tuning == "" {
			t.Errorf("%s missing rule summary or tuning guidance", tp.Rule.Name)
		}
		if tp.DefaultOn {
			defaultOn++
		}
		r := tp.Rule
		if names[r.Name] {
			t.Errorf("duplicate template name: %s", r.Name)
		}
		names[r.Name] = true
		r.Enabled = true
		e := rules.NewEngine()
		if err := e.Load([]rules.Rule{r}); err != nil {
			t.Fatalf("%s: %v", r.Name, err)
		}
		n := r.Count
		if n < 1 {
			n = 1
		}
		fired := false
		base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
		for i := 0; i < n; i++ {
			m := syslog.Parse(tp.Sample, "10.0.0.1", base.Add(time.Duration(i)*time.Second))
			m.Received = base.Add(time.Duration(i) * time.Second)
			if len(e.Process(m)) > 0 {
				fired = true
			}
		}
		if !fired {
			t.Errorf("%s: sample log did not fire\n  %s", r.Name, tp.Sample)
		}
	}
	if defaultOn != 29 {
		t.Errorf("got %d templates on by default on fresh installs, want 29 (7 generic + 22 vendor)", defaultOn)
	}
}

// Vendor-specific rules must not falsely catch other vendors' logs: each rule stays silent on other templates' samples.
func TestVendorTemplatesDoNotCrossFire(t *testing.T) {
	ts := Templates()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	for _, v := range vendorTemplates() {
		if v.Vendor == "SSL VPN" || v.Vendor == "IDS / IPS" || v.Vendor == "Firewall" || v.Vendor == "Switches (generic)" || v.Vendor == "Port" {
			continue // cross-vendor event templates are meant to catch vendor samples of the same fault
		}
		r := v.Rule
		for _, o := range ts {
			if o.Rule.Name == r.Name {
				continue
			}
			e := rules.NewEngine()
			if err := e.Load([]rules.Rule{r}); err != nil {
				t.Fatal(err)
			}
			m := syslog.Parse(o.Sample, "10.0.0.1", base)
			m.Received = base
			if len(e.Process(m)) > 0 {
				t.Errorf("%q falsely caught the sample of %q", r.Name, o.Rule.Name)
			}
		}
	}
}

// Vendor-specific templates must carry a source link, and the second sample (an alternate phrasing) must also fire.
func TestVendorTemplatesCiteSources(t *testing.T) {
	for _, v := range vendorTemplates() {
		if len(v.Source) < 12 || v.Source[:8] != "https://" {
			t.Errorf("%s: missing source link", v.Rule.Name)
		}
	}
}

func TestVendorVariants(t *testing.T) {
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	for name, line := range map[string]string{
		"H3C: IRF stack link down":                                  `<187>Dec 10 10:00:00 H3C %%10STM/3/STM_LINK_STATUS_DOWN: IRF port 2 is down.`,
		"Juniper: LDP neighbor or session down":                     `<189>Dec 10 10:00:00 mx1 rpd[2299]: RPD_LDP_SESSIONDOWN: LDP session 10.0.0.2 is down, reason: hold time expired`,
		"Cisco: Root Guard blocking (possible unauthorized switch)": `<186>Dec 10 10:00:00 sw1 123: %SPANTREE-2-ROOTGUARDBLOCK: Port 1/1 tried to become non-designated in VLAN 77.`,
	} {
		for _, v := range vendorTemplates() {
			if v.Rule.Name != name {
				continue
			}
			e := rules.NewEngine()
			_ = e.Load([]rules.Rule{v.Rule})
			m := syslog.Parse(line, "10.0.0.1", base)
			m.Received = base
			if len(e.Process(m)) == 0 {
				t.Errorf("%s: variant log did not fire\n  %s", name, line)
			}
		}
	}
}

// Template description completeness: each has an auto-generated logic summary and hand-written tuning guidance; 7 generic + 22 vendor faults are on by default.
func TestTemplateExplanations(t *testing.T) {
	wantOn := map[string]bool{
		"Device restart": true, "Port down": true, "BGP neighbor down": true,
		"OSPF / IS-IS neighbor down": true, "Loop / MAC flapping / broadcast storm": true,
		"Power / fan / temperature / UPS fault": true, "Emergency or alert severity log": true,
	}
	for _, r := range DefaultVendorRules() {
		wantOn[r.Name] = true
	}
	for _, tp := range Templates() {
		if tp.DefaultOn != wantOn[tp.Rule.Name] {
			t.Errorf("%s DefaultOn=%v, want %v", tp.Rule.Name, tp.DefaultOn, wantOn[tp.Rule.Name])
		}
		if len([]rune(tp.Tuning)) < 20 {
			t.Errorf("%s tuning guidance too short: %q", tp.Rule.Name, tp.Tuning)
		}
		if tp.Summary != rules.Summary(tp.Rule) {
			t.Errorf("%s summary does not match the one generated from the rule structure", tp.Rule.Name)
		}
	}
	// Spot-check that a counting template's summary states its threshold clearly.
	for _, tp := range Templates() {
		if tp.Rule.Name == "Port flapping (4 or more up/down in 10 minutes)" {
			for _, want := range []string{"at least 4 times within 10 minutes", "silent for 30 minutes", "further split by Port"} {
				if !contains(tp.Summary, want) {
					t.Errorf("port-flapping summary %q missing %q", tp.Summary, want)
				}
			}
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
