package web

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/githubflyideas/logbell/internal/portmon"
)

func fetchBackup(t *testing.T, c *client) (Backup, string) {
	t.Helper()
	resp, err := c.c.Get(c.e.srv.URL + "/api/v1/backup")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("backup: %v", err)
	}
	defer resp.Body.Close()
	var raw strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		raw.Write(buf[:n])
		if err != nil {
			break
		}
	}
	var b Backup
	if err := json.Unmarshal([]byte(raw.String()), &b); err != nil {
		t.Fatal(err)
	}
	return b, raw.String()
}

// The file people store on a shared drive must never contain a usable credential or password.
func TestBackupFileHoldsNoPlaintextSecrets(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	c.do("PUT", "/api/v1/notify", `[{"enabled":false,"name":"dd","type":"dingtalk","url":"https://oapi.dingtalk.com/robot/send?access_token=TOPSECRET","secret":"SECxyz"}]`)
	_, raw := fetchBackup(t, c)
	for _, bad := range []string{"SECxyz", "TOPSECRET", adminPass} {
		if strings.Contains(raw, bad) {
			t.Fatalf("backup contains %q in clear", bad)
		}
	}
}

// Restoring a backup made by another instance (different secret.key) must fail cleanly and change nothing.
func TestRestoreFromAnotherInstanceFailsWithoutDamage(t *testing.T) {
	a, b := newEnv(t), newEnv(t)
	ca, cb := a.client(), b.client()
	ca.login("admin", adminPass)
	cb.login("admin", adminPass)
	ca.do("PUT", "/api/v1/notify", `[{"enabled":false,"name":"dd","type":"dingtalk","url":"https://oapi.dingtalk.com/robot/send?access_token=SECxyz","secret":"TOPSECRET"}]`)
	bk, _ := fetchBackup(t, ca)
	before := len(b.cfg.Get().Rules)
	body, _ := json.Marshal(bk)
	code, m := cb.do("POST", "/api/v1/restore", string(body))
	if code != 400 {
		t.Fatalf("restore across keys: %d %v", code, m)
	}
	if !strings.Contains(m["error"].(map[string]any)["message"].(string), "secret.key") {
		t.Fatalf("the message must explain the key problem: %v", m)
	}
	if len(b.cfg.Get().Rules) != before || len(b.cfg.Get().Notify) != 0 {
		t.Fatal("a failed restore changed the running configuration")
	}
	if code, _ := cb.do("GET", "/api/v1/rules", ""); code != 200 {
		t.Fatalf("session was dropped by a failed restore: %d", code)
	}
}

// Truncated, wrong-product, wrong-format and structurally hostile restore files are refused.
func TestRestoreRejectsBadFiles(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	good, _ := fetchBackup(t, c)
	mutate := func(f func(*Backup)) string {
		x := good
		f(&x)
		b, _ := json.Marshal(x)
		return string(b)
	}
	cases := map[string]string{
		"wrong product": mutate(func(b *Backup) { b.Product = "Other" }),
		"future format": mutate(func(b *Backup) { b.Format = 99 }),
		"invalid rule":  mutate(func(b *Backup) { b.Settings.Rules[0].Match = "(" }),
		"truncated":     `{"product":"Logbell","format":1,"settings":{`,
		"not an object": `[1,2,3]`,
		"empty":         ``,
	}
	for name, body := range cases {
		if code, _ := c.do("POST", "/api/v1/restore", body); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
	if len(e.cfg.Get().Rules) != len(good.Settings.Rules) {
		t.Fatal("rejected restores must leave the rules alone")
	}
}

// Backup → restore on the same instance is the identity on the configuration.
func TestRestoreIsIdempotent(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	first, _ := fetchBackup(t, c)
	body, _ := json.Marshal(first)
	for i := 0; i < 3; i++ {
		if code, m := c.do("POST", "/api/v1/restore", string(body)); code != 200 {
			t.Fatalf("restore #%d: %d %v", i, code, m)
		}
		c = e.client()
		c.login("admin", adminPass)
	}
	again, _ := fetchBackup(t, c)
	a, _ := json.Marshal(first.Settings)
	b, _ := json.Marshal(again.Settings)
	if string(a) != string(b) {
		t.Fatal("settings drifted across repeated restores")
	}
}

// Restoring a v1.x backup file (with settings for removed features) into v2.0.0:
// the rest of the settings restore as usual, removed fields are dropped, with no error and no leftovers.
func TestRestoreV1BackupWithRemovedFeatures(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	good, _ := fetchBackup(t, c)
	raw, _ := json.Marshal(good)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	settings, _ := m["settings"].(map[string]any)
	settings["devices"] = []any{map[string]any{"enabled": false, "name": "core", "addr": "192.0.2.1", "community": "commSECRET99"}}
	settings["traffic_rules"] = []any{map[string]any{"name": "t", "metric": "bps", "kind": "above"}}
	settings["smart"] = map[string]any{"enabled": true, "hold_sec": 45}
	settings["dcasset_url"] = "https://dc.example"
	settings["report"] = map[string]any{"enabled": true, "time": "08:00"}
	body, _ := json.Marshal(m)
	if code, resp := c.do("POST", "/api/v1/restore", string(body)); code != 200 {
		t.Fatalf("v1 backup restore: %d %v", code, resp)
	}
	c = e.client()
	c.login("admin", adminPass)
	again, rawAgain := fetchBackup(t, c)
	if len(again.Settings.Rules) != len(good.Settings.Rules) {
		t.Fatalf("rules lost across v1 restore: %d -> %d", len(good.Settings.Rules), len(again.Settings.Rules))
	}
	for _, k := range []string{`"devices"`, `"traffic_rules"`, `"smart"`, `"dcasset_url"`, `"report"`, "commSECRET99"} {
		if strings.Contains(rawAgain, k) {
			t.Errorf("backup after v1 restore still contains %s", k)
		}
	}
	if code, _ := c.do("GET", "/api/v1/rules", ""); code != 200 {
		t.Fatalf("console must keep working after v1 restore: %d", code)
	}
}

const twoSwitches = `[
 {"id":"a","name":"Core","addr":"192.0.2.10","community":"Quartz-Community","enabled":false,"interval_sec":60,"confirm":3,
  "ports":[{"index":1,"name":"Gi0/1","tag":"uplink","enabled":true,"min_mbps":10,"up_pct":200,"down_pct":80},{"index":2,"name":"Gi0/2","enabled":true,"paused":true,"min_mbps":5,"up_pct":50,"down_pct":50}]},
 {"id":"b","name":"Edge","addr":"192.0.2.11","snmp_version":"v3","v3_user":"mon","v3_auth_proto":"sha256","v3_auth_pass":"Quartz-Auth-1","v3_priv_proto":"aes128","v3_priv_pass":"Quartz-Priv-1","enabled":false,"interval_sec":60,"confirm":3,"ports":[]}]`

func snmpEnv(t *testing.T) (*env, *client) {
	t.Helper()
	e := newEnv(t)
	e.s.PortMon = portmon.New(filepath.Join(e.dir, "portmon.json"))
	c := e.client()
	c.login("admin", adminPass)
	return e, c
}

// The devices polled over SNMP used to be missing from the backup: after a move every switch had to be set up again.
func TestBackupHoldsTheSNMPDevices(t *testing.T) {
	e, c := snmpEnv(t)
	if code, m := c.do("PUT", "/api/v1/portmon", twoSwitches); code != 200 {
		t.Fatalf("%d %v", code, m)
	}
	bk, raw := fetchBackup(t, c)
	for _, bad := range []string{"Quartz-Community", "Quartz-Auth-1", "Quartz-Priv-1"} {
		if strings.Contains(raw, bad) {
			t.Fatalf("backup contains %q in clear", bad)
		}
	}
	bk.Users = nil // stay signed in
	restore := func(want int) map[string]any {
		t.Helper()
		body, err := json.Marshal(bk)
		if err != nil {
			t.Fatal(err)
		}
		code, m := c.do("POST", "/api/v1/restore", string(body))
		if code != want {
			t.Fatalf("restore: %d %v, want %d", code, m, want)
		}
		return m
	}
	before := portConfigs(e.s.PortMon.Snapshot())
	if code, _ := c.do("PUT", "/api/v1/portmon", `[]`); code != 200 {
		t.Fatal(code)
	}
	if m := restore(200); m["portmon"] != true {
		t.Fatalf("%v", m)
	}
	was, _ := json.Marshal(before)
	now, _ := json.Marshal(portConfigs(e.s.PortMon.Snapshot()))
	if string(was) != string(now) {
		t.Fatalf("restored devices differ:\nwas %s\nnow %s", was, now)
	}
	if got := e.s.PortMon.ResolveCredentials("b", "192.0.2.11", 0, portmon.Credentials{Version: "v3"}); got.AuthPass != "Quartz-Auth-1" || got.PrivPass != "Quartz-Priv-1" {
		t.Fatal("the SNMPv3 passwords did not survive")
	}
	if got := e.s.PortMon.ResolveCredentials("a", "192.0.2.10", 0, portmon.Credentials{}); got.Community != "Quartz-Community" {
		t.Fatal("the community did not survive")
	}

	good := bk.PortMon
	bk.PortMon = nil // a backup from before
	restore(200)
	if n := len(e.s.PortMon.Snapshot()); n != 2 {
		t.Fatalf("a backup without SNMP devices must leave them alone: %d left", n)
	}
	bk.PortMon = []portmon.DeviceConfig{} // made while there were none
	restore(200)
	if n := len(e.s.PortMon.Snapshot()); n != 0 {
		t.Fatalf("%d devices left, the backup had none", n)
	}

	// Devices that are not valid stop the restore before anything is changed.
	rules := len(e.cfg.Get().Rules)
	bk.Settings.Rules = bk.Settings.Rules[:1]
	for name, bad := range map[string][]portmon.DeviceConfig{
		"no address": {{ID: "x"}}, "same id": {good[0], {ID: "a", Addr: "192.0.2.99"}}, "same address": {good[0], {ID: "z", Addr: "192.0.2.10"}},
	} {
		bk.PortMon = bad
		restore(400)
		if len(e.cfg.Get().Rules) != rules || len(e.s.PortMon.Snapshot()) != 0 {
			t.Fatalf("%s: a refused restore changed the configuration", name)
		}
	}
}

// The key of the other installation is missing: say so, and change nothing.
func TestSNMPDevicesOfAnotherInstallation(t *testing.T) {
	_, ca := snmpEnv(t)
	b, cb := snmpEnv(t)
	ca.do("PUT", "/api/v1/portmon", twoSwitches)
	bk, _ := fetchBackup(t, ca)
	body, _ := json.Marshal(bk)
	code, m := cb.do("POST", "/api/v1/restore", string(body))
	if code != 400 || !strings.Contains(m["error"].(map[string]any)["message"].(string), "secret.key") {
		t.Fatalf("%d %v", code, m)
	}
	if len(b.s.PortMon.Snapshot()) != 0 {
		t.Fatal("devices without usable credentials were taken over")
	}
}

// A backup of many switches is larger than any other request may be.
func TestLargeBackupRestores(t *testing.T) {
	e, c := snmpEnv(t)
	bk, _ := fetchBackup(t, c)
	bk.Users = nil
	for i := range 20 {
		d := portmon.DeviceConfig{ID: string(rune('a' + i)), Addr: "192.0.2." + string(rune('1'+i%9)), Port: 1000 + i}
		for p := 1; p <= 300; p++ {
			d.Ports = append(d.Ports, portmon.PortRule{Index: p, Name: "TenGigabitEthernet1/0/1", Alias: strings.Repeat("uplink ", 20), Enabled: true})
		}
		bk.PortMon = append(bk.PortMon, d)
	}
	body, _ := json.Marshal(bk)
	if len(body) <= maxBody {
		t.Fatalf("only %d bytes: this does not test the limit", len(body))
	}
	if code, m := c.do("POST", "/api/v1/restore", string(body)); code != 200 {
		t.Fatalf("%d %v", code, m)
	}
	if n := len(e.s.PortMon.Snapshot()); n != 20 {
		t.Fatalf("%d devices", n)
	}
}
