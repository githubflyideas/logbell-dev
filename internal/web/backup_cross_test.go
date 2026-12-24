package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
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
