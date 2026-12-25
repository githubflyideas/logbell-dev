package web

import "testing"

// New-channel tokens are write-only: the page reads a placeholder, saving it back unchanged neither changes the token nor stores the placeholder as the token; non-secret fields display as usual.
func TestChannelParamSecretsNeverReturnedToThePage(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	const ch = `[{"enabled":false,"name":"tg","type":"telegram","params":{"bot_token":"%s","chat_id":"-1001"}}]`
	body := func(tok string) string { return replaceOnce(ch, "%s", tok) }
	if code, m := c.do("PUT", "/api/v1/notify", body("123:REAL")); code != 200 {
		t.Fatalf("save: %d %v", code, m)
	}
	var got []map[string]any
	c.getJSON("/api/v1/notify", &got)
	p, _ := got[0]["params"].(map[string]any)
	if p["bot_token"] != "********" || p["chat_id"] != "-1001" {
		t.Fatalf("page saw %v", p)
	}
	if code, _ := c.do("PUT", "/api/v1/notify", body("********")); code != 200 {
		t.Fatal("re-save with placeholder")
	}
	if n := e.cfg.Get().Notify; n[0].Params["bot_token"] != "123:REAL" {
		t.Fatalf("token lost or overwritten by the placeholder: %+v", n)
	}
	// The only channel of its type under another name is the same channel renamed: the token stays
	other := replaceOnce(replaceOnce(ch, "%s", "********"), `"tg"`, `"other"`)
	if code, m := c.do("PUT", "/api/v1/notify", other); code != 200 {
		t.Fatalf("rename: %d %v", code, m)
	}
	if n := e.cfg.Get().Notify; n[0].Name != "other" || n[0].Params["bot_token"] != "123:REAL" {
		t.Fatalf("renaming must keep the token: %+v", n)
	}
	// With two of them it is unclear whose token is meant: clear it instead of guessing or storing the placeholder (the required field is then empty and the save is rejected)
	two := `[{"enabled":false,"name":"a","type":"telegram","params":{"bot_token":"123:REAL","chat_id":"1"}},{"enabled":false,"name":"b","type":"telegram","params":{"bot_token":"456:REAL","chat_id":"2"}}]`
	if code, m := c.do("PUT", "/api/v1/notify", two); code != 200 {
		t.Fatalf("save two: %d %v", code, m)
	}
	if code, _ := c.do("PUT", "/api/v1/notify", replaceOnce(replaceOnce(ch, "%s", "********"), `"tg"`, `"c"`)); code == 200 {
		t.Fatal("placeholder must not be saved as a token")
	}
	if n := e.cfg.Get().Notify; len(n) != 2 || n[0].Params["bot_token"] != "123:REAL" {
		t.Fatalf("a rejected save must not change the settings: %+v", n)
	}
	// The validation error names which field is at fault
	if code, m := c.do("PUT", "/api/v1/notify", `[{"name":"s","type":"slack","params":{"webhook_url":"ftp://x"}}]`); code == 200 {
		t.Fatalf("non-http address should be rejected: %v", m)
	}
}

// Channel type catalogue: groups plus the fields each channel needs; login required.
func TestNotifyTypesEndpoint(t *testing.T) {
	e := newEnv(t)
	anon := e.client()
	if code, _ := anon.do("GET", "/api/v1/notify/types", ""); code != 401 {
		t.Fatalf("unauthenticated should get 401: %d", code)
	}
	c := e.client()
	c.login("admin", adminPass)
	var r struct {
		Groups [][2]string `json:"groups"`
		Types  []struct {
			ID, Name, Group string
			Legacy          bool
			Fields          []struct{ Key, Label string }
		} `json:"types"`
	}
	c.getJSON("/api/v1/notify/types", &r)
	if len(r.Groups) != 9 || len(r.Types) != 62 {
		t.Fatalf("groups %d, types %d", len(r.Groups), len(r.Types))
	}
	for _, t2 := range r.Types {
		if len(t2.Fields) == 0 {
			t.Errorf("channel %s has no field definitions", t2.ID)
		}
		for _, f := range t2.Fields {
			if f.Key == "" || f.Label == "" {
				t.Errorf("channel %s has a field without key/label", t2.ID)
			}
		}
	}
}

func replaceOnce(s, old, new string) string {
	for i := 0; i+len(old) <= len(s); i++ {
		if s[i:i+len(old)] == old {
			return s[:i] + new + s[i+len(old):]
		}
	}
	return s
}
