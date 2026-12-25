package web

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/portmon"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/settings"
	"github.com/githubflyideas/logbell/internal/syslog"
)

// send makes a request with an optional If-Match and returns the status, the ETag and the body.
func (c *client) send(method, path, body, ifMatch string) (int, string, string) {
	c.e.t.Helper()
	req, err := http.NewRequest(method, c.e.srv.URL+path, strings.NewReader(body))
	if err != nil {
		c.e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", c.csrf)
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	resp, err := c.c.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		c.e.t.Fatal(err)
	}
	return resp.StatusCode, resp.Header.Get("ETag"), string(b)
}

const oneRule = `[{"name":"mine","enabled":true,"severity":"warning","match":"x","count":1,"window":"5m","cooldown":"0s"}]`

// Up to 3.7.2 the console could save a rule list it had never loaded, which left one rule out of
// 43. A list sent with the revision of an older one is refused, whatever the client's reason.
func TestAStaleListCannotReplaceTheCurrentOne(t *testing.T) {
	e := newEnv(t)
	e.s.PortMon = portmon.New(filepath.Join(e.dir, "portmon.json"))
	c := e.client()
	c.login("admin", adminPass)
	for path, change := range map[string]string{
		"/api/v1/rules":   oneRule,
		"/api/v1/notify":  `[{"enabled":false,"name":"hook","type":"webhook","url":"https://example.com/x"}]`,
		"/api/v1/portmon": `[{"id":"sw1","name":"core","addr":"10.0.0.1","community":"s3cret","enabled":false,"interval_sec":60,"confirm":2,"ports":[]}]`,
	} {
		code, first, before := c.send("GET", path, "", "")
		if code != 200 || first == "" {
			t.Fatalf("%s: %d, ETag %q", path, code, first)
		}
		if _, again, _ := c.send("GET", path, "", ""); again != first {
			t.Fatalf("%s: the revision must only change with the list", path)
		}
		code, _, body := c.send("PUT", path, change, `"something else"`)
		if code != http.StatusPreconditionFailed || !strings.Contains(body, ErrStale) {
			t.Fatalf("%s: a list never read must be refused: %d %s", path, code, body)
		}
		if _, _, now := c.send("GET", path, "", ""); now != before {
			t.Fatalf("%s: a refused save must change nothing", path)
		}
		code, second, _ := c.send("PUT", path, change, first)
		if code != 200 || second == "" || second == first {
			t.Fatalf("%s: with the current revision it must save: %d %q", path, code, second)
		}
		if _, got, _ := c.send("GET", path, "", ""); got != second {
			t.Fatalf("%s: PUT must return the new revision, got %q want %q", path, second, got)
		}
		if code, _, _ := c.send("PUT", path, "[]", first); code != http.StatusPreconditionFailed {
			t.Fatalf("%s: the old revision must no longer do: %d", path, code)
		}
		if code, _, _ := c.send("PUT", path, "[]", "*"); code != 200 {
			t.Fatalf("%s: If-Match: * accepts any current list: %d", path, code)
		}
		if code, _, _ := c.send("PUT", path, change, ""); code != 200 {
			t.Fatalf("%s: scripts without If-Match keep working: %d", path, code)
		}
	}
}

// Many clients adding a rule at once, each the way the console does it: nobody's rule may vanish.
func TestConcurrentAdditionsAllSurvive(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	before := len(e.cfg.Get().Rules)
	var wg sync.WaitGroup
	const n = 8
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			for {
				_, rev, body := c.send("GET", "/api/v1/rules", "", "")
				var rs []rules.Rule
				if err := json.Unmarshal([]byte(body), &rs); err != nil {
					t.Error(err)
					return
				}
				b, _ := json.Marshal(append(rs, rules.Rule{Name: name, Enabled: true, Match: "x", Severity: "info", Count: 1}))
				code, _, msg := c.send("PUT", "/api/v1/rules", string(b), rev)
				if code == 200 {
					return
				}
				if code != http.StatusPreconditionFailed {
					t.Errorf("%d %s", code, msg)
					return
				}
			}
		}("rule " + string(rune('a'+i)))
	}
	wg.Wait()
	if got := len(e.cfg.Get().Rules); got != before+n {
		t.Fatalf("%d rules, want %d", got, before+n)
	}
}

// Saving channels used to answer with the credentials it had just been careful not to send to the page.
func TestSavingChannelsDoesNotEchoCredentials(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	const list = `[{"enabled":false,"name":"m","type":"smtp","server":"smtp.example.com:587","from":"a@example.com","url":"b@example.com","user":"bot","secret":"SMTP-SECRET"},
		{"enabled":false,"name":"tg","type":"telegram","params":{"bot_token":"123:TG-SECRET","chat_id":"-1001"}}]`
	for _, body := range []string{list, strings.NewReplacer("SMTP-SECRET", maskedSecret, "123:TG-SECRET", maskedSecret).Replace(list)} {
		code, _, answer := c.send("PUT", "/api/v1/notify", body, "")
		if code != 200 || strings.Contains(answer, "SECRET") || strings.Count(answer, maskedSecret) != 2 {
			t.Fatalf("%d %s", code, answer)
		}
		if n := e.cfg.Get().Notify; n[0].Secret != "SMTP-SECRET" || n[1].Params["bot_token"] != "123:TG-SECRET" {
			t.Fatalf("masking the answer must not reach the saved channels: %+v", n)
		}
	}
}

// A rule list that cannot be written to disk must not run either: after a restart it would silently be gone.
func TestUnsavableRulesAreNotApplied(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	if code, _ := c.do("PUT", "/api/v1/rules", oneRule); code != 200 {
		t.Fatal(code)
	}
	if err := os.Mkdir(filepath.Join(e.dir, "settings.json.tmp"), 0o700); err != nil { // the save cannot create its file
		t.Fatal(err)
	}
	code, m := c.do("PUT", "/api/v1/rules", strings.NewReplacer("mine", "other", `"x"`, `"y"`).Replace(oneRule))
	if code != 500 || errCode(m) != ErrSaveFailed {
		t.Fatalf("%d %v", code, m)
	}
	if rs := e.cfg.Get().Rules; len(rs) != 1 || rs[0].Name != "mine" {
		t.Fatalf("the list in memory must be the one on disk: %+v", rs)
	}
	hits := func(line string) int { return len(e.s.Engine.Process(syslog.Parse(line, "10.0.0.1", time.Now()))) }
	if hits("<189>y") != 0 || hits("<189>x") != 1 {
		t.Fatal("the engine must keep running the saved rules")
	}
	if code, _ := c.do("PUT", "/api/v1/notify", `[{"enabled":false,"name":"h","type":"webhook","url":"https://example.com/x"}]`); code != 500 {
		t.Fatalf("channels: %d", code)
	}
	if n := e.cfg.Get().Notify; len(n) != 0 {
		t.Fatalf("channels must be rolled back too: %+v", n)
	}
}

// Restoring a backup applies all of it at once; file watching and the digest used to wait for a restart.
func TestRestoreAppliesFileWatchAndDigest(t *testing.T) {
	e := newEnv(t)
	logs := filepath.Join(t.TempDir(), "*.log")
	e.s.FileTailer = syslog.NewFileTailer(e.pipe, filepath.Join(e.dir, "offsets.json"))
	var digest []settings.DigestConfig
	e.s.OnDigestChange = func(d settings.DigestConfig) { digest = append(digest, d) }
	c := e.client()
	c.login("admin", adminPass)
	b := Backup{Product: "Logbell", Format: 1, Settings: settings.Settings{Rules: settings.DefaultRules(),
		FileWatch: &settings.FileWatch{Enabled: true, Paths: []string{logs}}, Digest: &settings.DigestConfig{Enabled: true, WaitSec: 30, IntervalSec: 90}}}
	body, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if code, m := c.do("POST", "/api/v1/restore", string(body)); code != 200 {
		t.Fatalf("%d %v", code, m)
	}
	if st := e.s.FileTailer.Status(); !st.Enabled || len(st.Patterns) != 1 || st.Patterns[0] != logs {
		t.Fatalf("file watching: %+v", st)
	}
	if len(digest) != 1 || digest[0].WaitSec != 30 || digest[0].IntervalSec != 90 {
		t.Fatalf("digest: %+v", digest)
	}
	b.Settings.FileWatch, b.Settings.Digest = nil, nil // a backup from before these settings existed
	if body, err = json.Marshal(b); err != nil {
		t.Fatal(err)
	}
	if code, m := c.do("POST", "/api/v1/restore", string(body)); code != 200 {
		t.Fatalf("%d %v", code, m)
	}
	if e.s.FileTailer.Status().Enabled || len(digest) != 2 || digest[1] != settings.DefaultDigest() {
		t.Fatalf("a missing section means its default: %+v %+v", e.s.FileTailer.Status(), digest)
	}
}
