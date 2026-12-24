package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

func legacySeeds() []rules.Rule {
	rs := DefaultRules()[:21]
	rev := map[string]string{}
	for zh, en := range legacySeedNames {
		rev[en] = zh
	}
	for i := range rs {
		rs[i].Name = rev[rs[i].Name]
		// the shape the old versions wrote to disk
		rs[i].Logic, rs[i].GroupBy = "all", "host"
		if rs[i].Count == 0 {
			rs[i].Count = 1
		}
		if rs[i].Window == 0 {
			rs[i].Window = rules.Duration(5 * time.Minute)
		}
	}
	return rs
}

func TestLegacyChineseSeedNamesRename(t *testing.T) {
	rs := legacySeeds()
	rs[0].Enabled = false // the switch is normal use, not a retune
	if !renameLegacySeedRules(rs) {
		t.Fatal("nothing renamed")
	}
	for i, want := range DefaultRules()[:21] {
		if rs[i].Name != want.Name {
			t.Errorf("rule %d: got %q, want %q", i, rs[i].Name, want.Name)
		}
	}
	if renameLegacySeedRules(rs) {
		t.Error("second run must be a no-op")
	}
}

func TestLegacyRenameLeavesUserRulesAlone(t *testing.T) {
	rs := legacySeeds()
	rs[1].Cooldown = rules.Duration(time.Hour)      // retuned seed still renames: exact legacy name
	rs[2].Name = "端口抖动（10 分钟内 up/down ≥ 4 次）- mine" // renamed seed
	rs = append(rs, rules.Rule{Name: "Device restart", Enabled: true, Events: []string{"reboot"}})
	renameLegacySeedRules(rs)
	if rs[1].Name != "Port down" {
		t.Errorf("retuned legacy seed not renamed: %q", rs[1].Name)
	}
	if !strings.HasSuffix(rs[2].Name, "- mine") {
		t.Errorf("user-renamed rule touched: %q", rs[2].Name)
	}
	if rs[0].Name != "设备重启" {
		t.Errorf("rule renamed into a taken name: %q", rs[0].Name)
	}
	if err := rules.Validate(rs); err != nil {
		t.Errorf("renamed set must validate: %v", err)
	}
}

// A config seeded by a Chinese-era version opens with English seed names,
// and the rename is written back to disk.
func TestOpenRenamesLegacySeedRules(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetRules(legacySeeds()); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range st2.Get().Rules {
		if _, zh := legacySeedNames[r.Name]; zh {
			t.Errorf("Chinese seed name survived open: %q", r.Name)
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "设备重启") {
		t.Error("rename was not written back")
	}
}
