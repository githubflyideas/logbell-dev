package kb_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/kb"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/settings"
	"github.com/githubflyideas/logbell/internal/syslog"
)

var curatedVendors = map[string]struct {
	minEntries int
	minBenign  int
	mnemonic   bool // true if syslog.Parse extracts Vendor/Module/Mnemonic directly
}{
	"cisco":    {minEntries: 100, minBenign: 15, mnemonic: true},
	"huawei":   {minEntries: 100, minBenign: 15, mnemonic: true},
	"juniper":  {minEntries: 80, minBenign: 12, mnemonic: true},
	"arista":   {minEntries: 60, minBenign: 10, mnemonic: true},
	"fortinet": {minEntries: 45, minBenign: 12, mnemonic: false},
	"paloalto": {minEntries: 30, minBenign: 10, mnemonic: false},
	"ruijie":   {minEntries: 30, minBenign: 8, mnemonic: true},
	"mikrotik": {minEntries: 25, minBenign: 8, mnemonic: false},
	"hp":       {minEntries: 40, minBenign: 12, mnemonic: false},
	"bmc":      {minEntries: 50, minBenign: 8, mnemonic: false},
	"f5":       {minEntries: 25, minBenign: 6, mnemonic: false},
}

func formatVendorSyslogLine(entry kb.Message) string {
	pri := 184 + entry.Severity // local7.<severity>
	switch entry.Vendor {
	case "cisco":
		return fmt.Sprintf("<%d>Dec 10 10:00:00 cisco-dev1 123: %s", pri, entry.Example)
	case "huawei":
		return fmt.Sprintf("<%d>Dec 10 10:00:00 hw-dev1 %s", pri, entry.Example)
	case "juniper":
		return fmt.Sprintf("<%d>Dec 10 10:00:00 jnp-dev1 %s", pri, entry.Example)
	case "arista":
		return fmt.Sprintf("<%d>Dec 10 10:00:00 eos-dev1 %s", pri, entry.Example)
	case "ruijie":
		return fmt.Sprintf("<%d>Dec 10 10:00:00 rg-sw1 %s", pri, entry.Example)
	case "fortinet":
		return fmt.Sprintf("<%d>Dec 10 10:00:00 fgt1 %s", pri, entry.Example)
	case "paloalto":
		return fmt.Sprintf("<%d>Dec 10 10:00:00 pa1 %s", pri, entry.Example)
	case "mikrotik":
		return fmt.Sprintf("<%d>Dec 10 10:00:00 MikroTik %s", pri, entry.Example)
	case "hp":
		return fmt.Sprintf("<%d>Dec 10 10:00:00 aruba1 %s", pri, entry.Example)
	case "bmc":
		return fmt.Sprintf("<%d>Dec 10 10:00:00 srv1-bmc %s", pri, entry.Example)
	case "f5":
		return fmt.Sprintf("<%d>Dec 10 10:00:00 f5-lb1 %s", pri, entry.Example)
	default:
		return fmt.Sprintf("<%d>Dec 10 10:00:00 dev1 %s", pri, entry.Example)
	}
}

func TestCuratedVendorsKBIntegrityAndParsing(t *testing.T) {
	lib, err := kb.Default()
	if err != nil {
		t.Fatalf("kb.Default() failed: %v", err)
	}
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

	counts := map[string]int{}
	benignCounts := map[string]int{}
	eventCounts := map[string]int{}

	for _, entry := range lib.Messages {
		spec, ok := curatedVendors[entry.Vendor]
		if !ok {
			continue
		}
		counts[entry.Vendor]++
		if entry.Benign {
			benignCounts[entry.Vendor]++
		}
		if entry.Severity < 0 || entry.Severity > 7 {
			t.Errorf("%s/%s/%s: invalid severity %d", entry.Vendor, entry.Module, entry.Mnemonic, entry.Severity)
		}
		if len(entry.Templates) == 0 {
			t.Errorf("%s/%s/%s: empty templates", entry.Vendor, entry.Module, entry.Mnemonic)
		}
		if entry.Example == "" {
			t.Errorf("%s/%s/%s: empty example", entry.Vendor, entry.Module, entry.Mnemonic)
		}
		if entry.Note == "" {
			t.Errorf("%s/%s/%s: empty note", entry.Vendor, entry.Module, entry.Mnemonic)
		}
		if len(entry.Docs) == 0 && entry.Source == "" {
			t.Errorf("%s/%s/%s: missing docs/source", entry.Vendor, entry.Module, entry.Mnemonic)
		}
		for _, docID := range entry.Docs {
			if _, ok := lib.Source(entry.Vendor, docID); !ok {
				t.Errorf("%s/%s/%s: unknown source doc %q", entry.Vendor, entry.Module, entry.Mnemonic, docID)
			}
		}

		raw := formatVendorSyslogLine(entry)
		parsed := syslog.Parse(raw, "10.0.0.1", now)

		if spec.mnemonic {
			wantParsedVendor := entry.Vendor
			if entry.Vendor == "arista" || entry.Vendor == "ruijie" {
				wantParsedVendor = "cisco"
			}
			if parsed.Vendor != wantParsedVendor {
				t.Errorf("%s/%s/%s: parsed vendor = %q, want %q (raw=%s)", entry.Vendor, entry.Module, entry.Mnemonic, parsed.Vendor, wantParsedVendor, raw)
			}
			if !strings.EqualFold(parsed.Module, entry.Module) || !strings.EqualFold(parsed.Mnemonic, entry.Mnemonic) {
				t.Errorf("%s/%s/%s: parsed %s/%s != KB entry (raw=%s)", entry.Vendor, entry.Module, entry.Mnemonic, parsed.Module, parsed.Mnemonic, raw)
			}
			if _, ok := lib.Lookup(entry.Vendor, parsed.Module, parsed.Mnemonic); !ok {
				t.Errorf("%s/%s/%s: kb.Lookup failed for parsed %s/%s", entry.Vendor, entry.Module, entry.Mnemonic, parsed.Module, parsed.Mnemonic)
			}
			if hits := lib.ByMnemonic(parsed.Mnemonic); len(hits) == 0 {
				t.Errorf("%s/%s/%s: kb.ByMnemonic(%q) returned empty", entry.Vendor, entry.Module, entry.Mnemonic, parsed.Mnemonic)
			}
		}

		if entry.Event != "" {
			eventCounts[entry.Vendor]++
			if !syslog.KnownEvent(entry.Event) {
				t.Errorf("%s/%s/%s: unknown event ID %q", entry.Vendor, entry.Module, entry.Mnemonic, entry.Event)
			}
			if !parsed.HasEvent(entry.Event) {
				t.Errorf("%s/%s/%s: parsed example did NOT trigger expected event %q (got events=%v, example=%s)",
					entry.Vendor, entry.Module, entry.Mnemonic, entry.Event, parsed.Events, entry.Example)
			}
		}
	}

	totalEntries, totalEvents, totalBenign := 0, 0, 0
	for v, req := range curatedVendors {
		totalEntries += counts[v]
		totalEvents += eventCounts[v]
		totalBenign += benignCounts[v]
		if counts[v] < req.minEntries {
			t.Errorf("%s: got %d KB entries, want >= %d", v, counts[v], req.minEntries)
		}
		if benignCounts[v] < req.minBenign {
			t.Errorf("%s: got %d benign entries, want >= %d", v, benignCounts[v], req.minBenign)
		}
		t.Logf("Vendor %-9s: %3d KB entries (%2d event-mapped, %2d benign negative samples)", v, counts[v], eventCounts[v], benignCounts[v])
	}
	t.Logf("TOTAL (curated vendors): %d KB entries (%d event-mapped, %d benign negative samples)", totalEntries, totalEvents, totalBenign)
}

func TestAllTemplatesGoldenPositiveAndNegative(t *testing.T) {
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	templates := settings.Templates()

	var vendorTemplates []settings.Template
	var vendorRules []rules.Rule
	for _, tpl := range templates {
		if tpl.Vendor == "" {
			continue
		}
		vendorTemplates = append(vendorTemplates, tpl)
		r := tpl.Rule
		r.Enabled = true
		vendorRules = append(vendorRules, r)
	}
	if len(vendorTemplates) < 60 {
		t.Fatalf("expected >= 60 vendor templates, got %d", len(vendorTemplates))
	}
	if err := rules.Validate(vendorRules); err != nil {
		t.Fatalf("rules.Validate failed on vendor templates: %v", err)
	}

	// 1. Positive verification: EVERY template in settings.Templates() MUST fire on its own sample.
	for _, tpl := range templates {
		if tpl.Tuning == "" {
			t.Errorf("template %q is missing tuning guidance", tpl.Rule.Name)
		}
		if tpl.Vendor != "" && tpl.Source == "" {
			t.Errorf("vendor template %q is missing source URL", tpl.Rule.Name)
		}
		if tpl.Sample == "" {
			t.Errorf("template %q is missing sample log", tpl.Rule.Name)
			continue
		}
		r := tpl.Rule
		r.Enabled = true
		eng := rules.NewEngine()
		if err := eng.Load([]rules.Rule{r}); err != nil {
			t.Fatalf("engine Load failed for %q: %v", r.Name, err)
		}
		need := r.Count
		if need <= 0 {
			need = 1
		}
		fired := false
		for i := 0; i < need; i++ {
			msg := syslog.Parse(tpl.Sample, "10.0.0.1", now.Add(time.Duration(i)*time.Second))
			if alerts := eng.Process(msg); len(alerts) > 0 {
				fired = true
				break
			}
		}
		if !fired {
			t.Errorf("Template %q did NOT fire on its own sample (count=%d): %s", r.Name, need, tpl.Sample)
		}
	}

	// 2. Negative verification: ALL benign KB entries across all curated vendors MUST NOT false-positive
	// on any vendor template or any default-on built-in fault rule.
	lib, err := kb.Default()
	if err != nil {
		t.Fatalf("kb.Default() failed: %v", err)
	}
	var guardRules []rules.Rule
	guardRules = append(guardRules, vendorRules...)
	seen := map[string]bool{}
	for _, r := range guardRules {
		seen[r.Name] = true
	}
	for _, r := range settings.DefaultRules() {
		if r.Enabled && !seen[r.Name] {
			guardRules = append(guardRules, r)
		}
	}

	benignTested := 0
	for _, entry := range lib.Messages {
		if _, ok := curatedVendors[entry.Vendor]; !ok || !entry.Benign {
			continue
		}
		benignTested++
		raw := formatVendorSyslogLine(entry)
		msg := syslog.Parse(raw, "10.0.0.1", now)
		matched, err := rules.Test(guardRules, msg)
		if err != nil {
			t.Fatalf("rules.Test failed on benign %s/%s/%s: %v", entry.Vendor, entry.Module, entry.Mnemonic, err)
		}
		if len(matched) > 0 {
			t.Errorf("FALSE POSITIVE: benign %s log %s/%s matched rules %v (example=%s)",
				entry.Vendor, entry.Module, entry.Mnemonic, matched, entry.Example)
		}
	}
	t.Logf("Verified ALL %d templates (%d vendor + %d generic, 100%% positive fire) and %d benign negative samples (0 false positives)",
		len(templates), len(vendorTemplates), len(templates)-len(vendorTemplates), benignTested)
}

// Runtime KB: a parsed vendor line matches its KB entry, and the hit is
// attached to rule suggestions and fired alerts.
func TestRuntimeKBMatchAttached(t *testing.T) {
	lib, err := kb.Default()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	raw := `<187>Dec 10 10:00:00 f5-lb1 notice mcpd[5418]: 01071682:5: SNMP_TRAP: Virtual /Common/vs_https has become unavailable`
	msg := syslog.Parse(raw, "10.0.0.10", now)
	if msg.Vendor != "f5" || msg.Mnemonic != "01071682" {
		t.Fatalf("parsed vendor=%q mnemonic=%q, want f5/01071682", msg.Vendor, msg.Mnemonic)
	}
	hit, ok := lib.Match(msg.Vendor, msg.Module, msg.Mnemonic, msg.Raw)
	if !ok || hit.Note == "" || hit.DocURL == "" {
		t.Fatalf("kb.Match missed F5 line: %+v ok=%v", hit, ok)
	}
	if sug := rules.Suggest(msg); sug.KB == nil || sug.KB.Mnemonic != "01071682" {
		t.Fatalf("Suggest missing KB hit: %+v", sug.KB)
	}
	eng := rules.NewEngine()
	if err := eng.Load([]rules.Rule{{Enabled: true, Severity: "critical", Name: "F5 VIP down", Match: `01071682:`}}); err != nil {
		t.Fatal(err)
	}
	alerts := eng.Process(msg)
	if len(alerts) != 1 || alerts[0].KB == nil || alerts[0].KB.DocURL == "" {
		t.Fatalf("alert missing KB attachment: %+v", alerts)
	}
	// Every curated entry is reachable through Match by its own example.
	for _, e := range lib.Messages {
		if _, ok := curatedVendors[e.Vendor]; !ok {
			continue
		}
		if _, ok := lib.Match(e.Vendor, e.Module, e.Mnemonic, e.Example); !ok {
			t.Errorf("kb.Match missed %s/%s/%s", e.Vendor, e.Module, e.Mnemonic)
		}
	}
}
