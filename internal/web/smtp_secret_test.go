package web

import (
	"strings"
	"testing"
)

// The SMTP password is write-only: the page reads a placeholder, and saving it back unchanged neither changes the password nor stores the placeholder as the password.
func TestSMTPPasswordIsNeverReturnedToThePage(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	const ch = `{"enabled":false,"name":"mail1","type":"smtp","server":"smtp.example.com:587","from":"lb@example.com","url":"ops@example.com","user":"bot","secret":"%s"}`
	if code, m := c.do("PUT", "/api/v1/notify", "["+strings.Replace(ch, "%s", "realPASS1", 1)+"]"); code != 200 {
		t.Fatalf("save: %d %v", code, m)
	}
	var got []map[string]any
	c.getJSON("/api/v1/notify", &got)
	if len(got) != 1 || got[0]["secret"] != "********" {
		t.Fatalf("page sees %v", got)
	}
	// Page sends the placeholder back unchanged -> password unchanged
	if code, _ := c.do("PUT", "/api/v1/notify", "["+strings.Replace(ch, "%s", "********", 1)+"]"); code != 200 {
		t.Fatal("resave with placeholder")
	}
	if n := e.cfg.Get().Notify; len(n) != 1 || n[0].Secret != "realPASS1" {
		t.Fatalf("password lost or overwritten: %+v", n)
	}
	// Renaming keeps it too; switching to a nonexistent channel clears it instead of treating the placeholder as the password
	renamed := strings.Replace(strings.Replace(ch, "%s", "********", 1), `"mail1"`, `"mail2"`, 1)
	c.do("PUT", "/api/v1/notify", "["+renamed+"]")
	if n := e.cfg.Get().Notify; n[0].Secret != "realPASS1" {
		t.Fatalf("rename dropped password: %+v", n)
	}
	other := strings.Replace(strings.Replace(renamed, `"bot"`, `"someoneelse"`, 1), "mail2", "mail3", 1)
	c.do("PUT", "/api/v1/notify", "["+other+"]")
	if n := e.cfg.Get().Notify; n[0].Secret == "********" {
		t.Fatal("placeholder stored as the password")
	}
}
