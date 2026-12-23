package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestBackupRestore(t *testing.T) {
	e := newEnv(t)
	adm := e.client()
	adm.login("admin", adminPass)
	adm.do("POST", "/api/v1/users", `{"name":"carol","role":"viewer","password":"Viewer-Pass-2026"}`)
	req, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/backup", nil)
	resp, err := adm.c.Do(req)
	if err != nil || resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Disposition"), "logbell-backup-") {
		t.Fatalf("backup: %v", err)
	}
	var b Backup
	json.NewDecoder(resp.Body).Decode(&b)
	resp.Body.Close()
	if b.Product != "LogBell" || len(b.Users) != 2 || len(b.Settings.Rules) == 0 || b.Users[0].Hash == "" {
		t.Fatalf("%+v", b)
	}
	// Change the settings, then restore
	adm.do("PUT", "/api/v1/rules", `[]`)
	adm.do("DELETE", "/api/v1/users?name=carol", "")
	body, _ := json.Marshal(b)
	if code, m := adm.do("POST", "/api/v1/restore", string(body)); code != 200 || m["users"] != true {
		t.Fatalf("restore: %d %v", code, m)
	}
	if len(e.cfg.Get().Rules) != len(b.Settings.Rules) || len(e.usr.List()) != 2 {
		t.Fatal("not restored")
	}
	// All sessions are invalidated after accounts are restored
	if code, _ := adm.do("GET", "/api/v1/rules", ""); code != 401 {
		t.Fatalf("should have to log in again after accounts are restored: %d", code)
	}
	adm = e.client()
	adm.login("admin", adminPass)
	bad := []string{`{"product":"Other","format":1}`, `{"product":"LogBell","format":2}`, `x`,
		`{"product":"LogBell","format":1,"settings":{"rules":[{"name":""}]}}`}
	for _, x := range bad {
		if code, _ := adm.do("POST", "/api/v1/restore", x); code != 400 {
			t.Fatalf("should be rejected: %s", x)
		}
	}
	// Account backup with no admin: settings restored, accounts rejected
	b.Users = b.Users[1:]
	if b.Users[0].Role == "admin" {
		b.Users[0].Role = "viewer"
	}
	body, _ = json.Marshal(b)
	if code, m := adm.do("POST", "/api/v1/restore", string(body)); code != 400 || !strings.Contains(m["error"].(map[string]any)["message"].(string), "accounts were not") {
		t.Fatalf("%d %v", code, m)
	}
	// Password hashes must not appear in the audit log
	for _, r := range e.aud.Recent(100) {
		if strings.Contains(r.Detail, b.Users[0].Hash) {
			t.Fatal("audit log leaks a hash")
		}
	}
	// Read-only accounts cannot back up
	v := e.client()
	v.login("carol", "Viewer-Pass-2026")
	v.do("POST", "/api/v1/password", `{"old_password":"Viewer-Pass-2026","new_password":"Viewer-Pass-2027"}`)
	if code, _ := v.do("GET", "/api/v1/backup", ""); code != 403 {
		t.Fatal("viewer backup")
	}
}
