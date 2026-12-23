package settings

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/githubflyideas/logbell/internal/notify"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/secret"
)

func write(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func raw(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestOpenRejectsEveryKindOfBadFile(t *testing.T) {
	cases := map[string]string{
		"not json":          `{bad`,
		"wrong type":        `{"rules":"x"}`,
		"rule without name": `{"rules":[{"match":"x"}]}`,
		"rule bad regex":    `{"rules":[{"name":"a","match":"("}]}`,
		"duplicate rules":   `{"rules":[{"name":"a","match":"x"},{"name":"a","match":"y"}]}`,
		"bad syslog addr":   `{"syslog_addr":"abc"}`,
		"wrong-key secret":  `{"notify":[{"name":"n","type":"webhook","url":"enc:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}`,
		"truncated":         `{"rules":[{"name":"a","match":"x"}`,
		"empty file":        ``,
	}
	for name, body := range cases {
		dir := t.TempDir()
		write(t, dir, body)
		if _, err := Open(dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
		// a bad file is never silently replaced by defaults
		if got := raw(t, dir); got != body {
			t.Errorf("%s: the file was modified", name)
		}
	}
}

func TestOpenMigratesPlaintextSecrets(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, `{"notify":[{"enabled":true,"name":"n","type":"dingtalk","url":"https://oapi.dingtalk.com/robot/send?access_token=PLAINTOKEN","secret":"PLAINSIGN"}],
		"devices":[{"enabled":true,"name":"d","addr":"10.0.0.1","community":"plaincomm","version":"v2c","interval":60}],"traffic_rules":[{"name":"x"}],"smart":{"enabled":true},"dcasset_url":"https://dc.example","report":{"enabled":true}}`)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := s.Get()
	if g.Notify[0].Secret != "PLAINSIGN" {
		t.Fatalf("values must survive migration: %+v", g)
	}
	disk := raw(t, dir)
	for _, p := range []string{"PLAINTOKEN", "PLAINSIGN", "plaincomm", `"devices"`, `"traffic_rules"`, `"smart"`, `"dcasset_url"`, `"report"`} {
		if strings.Contains(disk, p) {
			t.Errorf("%s still in plaintext on disk after the first start", p)
		}
	}
	if !strings.Contains(disk, "enc:v1:") {
		t.Fatal("secrets must be sealed")
	}
	// opening again changes nothing
	before := raw(t, dir)
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	if raw(t, dir) != before {
		t.Fatal("a clean start must not rewrite the file")
	}
}

func TestOpenFillsMissingSections(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, `{}`)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := s.Get()
	if g.Notify == nil || len(g.Rules) != 0 {
		t.Fatalf("%+v", g)
	}
	// the JSON the web page receives has arrays, never null
	b, _ := json.Marshal(g)
	if strings.Contains(string(b), `"notify":null`) || strings.Contains(string(b), `"rules":null`) {
		t.Fatalf("null in %s", b)
	}
}

func TestReplaceValidatesBeforeChangingAnything(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	s.SetNotify([]notify.Target{{Name: "orig", Type: "webhook", URL: "https://orig.example/x"}})
	before := raw(t, dir)
	bad := []Settings{
		{Rules: []rules.Rule{{Name: "", Match: "x"}}},
		{Rules: []rules.Rule{{Name: "a", Match: "("}}},
		{SyslogAddr: "0"},
	}
	for i, b := range bad {
		if _, err := s.Replace(b); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	if raw(t, dir) != before || s.Get().Notify[0].Name != "orig" {
		t.Fatal("a rejected Replace must change nothing, on disk or in memory")
	}
	good := Settings{Rules: []rules.Rule{{Enabled: true, Name: "new", Match: "x"}}, Notify: []notify.Target{{Name: "n2", Type: "feishu", URL: "https://f.example/h"}}}
	out, err := s.Replace(good)
	if err != nil || len(out.Rules) != 1 || out.Rules[0].Severity != "warning" || out.Notify == nil {
		t.Fatalf("%+v %v", out, err)
	}
	s2, _ := Open(dir)
	if g := s2.Get(); len(g.Rules) != 1 || g.Rules[0].Name != "new" || g.Notify[0].Name != "n2" {
		t.Fatalf("Replace must be durable: %+v", g)
	}
}

func TestSealedBackupRoundTripAcrossInstances(t *testing.T) {
	a, _ := Open(t.TempDir())
	a.SetNotify([]notify.Target{{Enabled: true, Name: "n", Type: "webhook", URL: "https://h.example/SECRETPATH", Secret: "S1"}})
	sealed := a.Sealed()
	b, _ := json.Marshal(sealed)
	for _, p := range []string{"SECRETPATH", `"S1"`} {
		if strings.Contains(string(b), p) {
			t.Errorf("backup contains %s in the clear", p)
		}
	}
	// the same instance can read its own backup back
	var back Settings
	json.Unmarshal(b, &back)
	un, err := a.Unseal(back)
	if err != nil || un.Notify[0].Secret != "S1" {
		t.Fatalf("%+v %v", un, err)
	}
	// another instance (different secret.key) must refuse it with the specific error
	other, _ := Open(t.TempDir())
	if _, err := other.Unseal(back); err != secret.ErrWrongKey {
		t.Fatalf("a backup from another instance: %v", err)
	}
	// plaintext values in an old backup are accepted as they are
	plain := Settings{Notify: []notify.Target{{Name: "n", Type: "webhook", URL: "https://plain.example/x"}}}
	if u, err := other.Unseal(plain); err != nil || u.Notify[0].URL != "https://plain.example/x" {
		t.Fatalf("%+v %v", u, err)
	}
	// Unseal does not modify its argument
	if back.Notify[0].URL == "https://h.example/SECRETPATH" {
		t.Fatal("Unseal changed the caller's value")
	}
}

func TestSaveIsAtomicAndPrivate(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	for i := 0; i < 20; i++ {
		if err := s.SetRules([]rules.Rule{{Enabled: true, Name: "r", Match: "x"}}); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dir, "settings.json.tmp")); err == nil {
			t.Fatal("a temporary file was left behind")
		}
		var v Settings
		if err := json.Unmarshal([]byte(raw(t, dir)), &v); err != nil {
			t.Fatalf("the file on disk must always be complete JSON: %v", err)
		}
	}
	fi, _ := os.Stat(filepath.Join(dir, "settings.json"))
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	if kf, err := os.Stat(filepath.Join(dir, "secret.key")); err != nil || (runtime.GOOS != "windows" && kf.Mode().Perm() != 0o600) {
		t.Fatalf("secret.key: %v %v", kf, err)
	}
}

func TestSaveFailureIsReported(t *testing.T) {
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("root can write anywhere; Windows ignores directory mode bits")
	}
	dir := t.TempDir()
	s, _ := Open(dir)
	os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	if err := s.SetRules(nil); err == nil {
		t.Fatal("a failed write must be an error, not silent")
	}
}

func TestWriteFileSyncCleansUp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	if err := writeFileSync(path+".tmp", path, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := writeFileSync(path+".tmp", path, []byte("two")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "two" {
		t.Fatalf("%q", b)
	}
	if _, err := os.Stat(path + ".tmp"); err == nil {
		t.Fatal("temp file left")
	}
	if err := writeFileSync(filepath.Join(dir, "no", "such", "dir", "f.tmp"), path, []byte("x")); err == nil {
		t.Fatal("missing directory")
	}
}

func TestGetIsolatesCallers(t *testing.T) {
	s, _ := Open(t.TempDir())
	s.SetNotify([]notify.Target{{Name: "n", Type: "webhook", URL: "https://x.example/1"}})
	g := s.Get()
	g.Notify[0].Name = "tampered"
	g.Rules[0].Name = "tampered"
	g2 := s.Get()
	if g2.Notify[0].Name == "tampered" || g2.Rules[0].Name == "tampered" {
		t.Fatal("callers share memory with the store")
	}
}

// Restoring an old backup (a whole Settings JSON) likewise tolerates removed fields.
func TestReplaceToleratesRemovedFields(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	var old Settings
	body := `{"rules":[{"enabled":true,"name":"from-backup","match":"x"}],
		"notify":[{"enabled":true,"name":"n","type":"webhook","url":"https://h.example/x"}],
		"devices":[{"addr":"10.0.0.1","community":"c"}],
		"traffic_rules":[{"name":"t","metric":"bps","kind":"above"}],
		"smart":{"enabled":true,"hold_sec":45},
		"dcasset_url":"https://dc.example","dcasset_token":"tok",
		"report":{"enabled":true,"time":"08:00"}}`
	if err := json.Unmarshal([]byte(body), &old); err != nil {
		t.Fatal(err)
	}
	out, err := s.Replace(old)
	if err != nil {
		t.Fatalf("restoring a v1 backup must work: %v", err)
	}
	if len(out.Rules) != 1 || out.Rules[0].Name != "from-backup" || len(out.Notify) != 1 {
		t.Fatalf("backup content lost: %+v", out)
	}
	disk := raw(t, dir)
	for _, k := range []string{`"devices"`, `"traffic_rules"`, `"smart"`, `"dcasset"`, `"report"`} {
		if strings.Contains(disk, k) {
			t.Errorf("restored settings.json still contains %s", k)
		}
	}
}
