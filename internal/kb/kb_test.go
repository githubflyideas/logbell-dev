package kb

import (
	"regexp"
	"strings"
	"testing"
)

func TestKBIntegrity(t *testing.T) {
	k, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(k.Messages); n < 2000 {
		t.Fatalf("H3C library has only %d entries, want at least 2000", n)
	}
	keywords := 0
	for _, m := range k.Messages {
		if m.Keyword() {
			keywords++
			if m.Module == "" || m.Mnemonic == "" || m.Example == "" || m.Note == "" || len(m.Templates) == 0 || !strings.HasPrefix(m.Source, "https://") {
				t.Fatalf("keyword entry missing fields (must have a source link and a note): %+v", m)
			}
			continue
		}
		if m.Module == "" || m.Mnemonic == "" || len(m.Templates) == 0 || m.Severity < 0 || m.Severity > 7 {
			t.Fatalf("missing fields: %+v", m)
		}
		// The example must carry the entry in the vendor's own format:
		// H3C/Huawei MODULE/severity/MNEMONIC, Cisco/Arista/Ruijie %MODULE-severity-MNEMONIC,
		// Juniper MODULE[pid]: MNEMONIC.
		sev := string(rune('0' + m.Severity))
		forms := []string{
			m.Module + "/" + sev + "/" + m.Mnemonic,
			"%" + m.Module + "-" + sev + "-" + m.Mnemonic,
			m.Module + "[",
		}
		matched := strings.Contains(m.Example, forms[0]) || strings.Contains(m.Example, forms[1]) ||
			(strings.Contains(m.Example, forms[2]) && strings.Contains(m.Example, m.Mnemonic)) ||
			strings.Contains(m.Example, m.Module+": "+m.Mnemonic)
		if !matched {
			t.Fatalf("example does not match entry: %s/%s/%s\n  %s", m.Module, sev, m.Mnemonic, m.Example)
		}
		if len(m.Docs) == 0 {
			t.Fatalf("%s has no source", m.Mnemonic)
		}
		for _, d := range m.Docs {
			s, ok := k.Source(m.Vendor, d)
			if !ok || !strings.HasPrefix(s.URL, "https://") {
				t.Fatalf("%s source %q is invalid", m.Mnemonic, d)
			}
		}
	}
}

func TestKBKeywordEntries(t *testing.T) {
	k, _ := Default()
	m, ok := k.Lookup("linux", "kernel", "oom_killed")
	if !ok || !m.Keyword() || m.Example == "" {
		t.Fatalf("Linux entry missing or fields wrong: %+v", m)
	}
	if b, _ := k.Lookup("linux", "kernel", "ata_hard_reset"); !b.Benign {
		t.Error("ata hard resetting link must be marked benign")
	}
	found := false
	for _, v := range k.Vendors() {
		found = found || v == "linux"
	}
	if !found {
		t.Error("vendor list has no linux")
	}
}

// Spot checks: these are verbatim from the manuals, so a bad extraction shows at once.
func TestKBSpotCheck(t *testing.T) {
	k, _ := Default()
	for _, c := range []struct {
		module, mn string
		sev        int
		contains   string
	}{
		{"STM", "STM_LINK_DOWN", 3, "IRF port [UINT32] went down"},
		{"IFNET", "LINK_UPDOWN", 5, "Line protocol state on the interface"},
		{"LAGG", "LAGG_INACTIVE_PHYSTATE", 6, "inactive state"},
		{"BFD", "BFD_CHANGE_FSM", 5, "Sta: [STRING]->[STRING]"},
	} {
		m, ok := k.Lookup("h3c", c.module, c.mn)
		if !ok {
			t.Errorf("missing %s/%s", c.module, c.mn)
			continue
		}
		if m.Severity != c.sev || !strings.Contains(strings.Join(m.Templates, "|"), c.contains) {
			t.Errorf("%s/%s content mismatch: %+v", c.module, c.mn, m)
		}
	}
	if got := k.ByMnemonic("link_updown"); len(got) == 0 {
		t.Error("cannot find LINK_UPDOWN by mnemonic")
	}
	if _, ok := k.Lookup("h3c", "NOPE", "NOPE"); ok {
		t.Error("a nonexistent entry should not be found")
	}
	if v := k.Vendors(); len(v) < 5 || !contains(v, "h3c") || !contains(v, "mikrotik") {
		t.Errorf("vendor list: %v", v)
	}
}

func contains(s []string, x string) bool {
	for _, v := range s {
		if v == x {
			return true
		}
	}
	return false
}

// KB notes are shown in the console and in alert details in every language,
// so the source note is English like the rest of the interface text.
func TestKBNotesAreEnglish(t *testing.T) {
	k, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	han := regexp.MustCompile(`[\x{4e00}-\x{9fff}]`)
	for _, m := range k.Messages {
		if han.MatchString(m.Note) {
			t.Errorf("%s/%s note is not English: %q", m.Vendor, m.Mnemonic, m.Note)
		}
	}
}
