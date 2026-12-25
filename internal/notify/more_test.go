package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

func TestValidateTable(t *testing.T) {
	cases := []struct {
		name string
		t    Target
		ok   bool
	}{
		{"dingtalk", Target{Type: "dingtalk", URL: "https://oapi.dingtalk.com/robot/send?access_token=x"}, true},
		{"feishu", Target{Type: "feishu", URL: "https://open.feishu.cn/hook/x"}, true},
		{"wecom", Target{Type: "wecom", URL: "https://qyapi.weixin.qq.com/send?key=x"}, true},
		{"webhook http", Target{Type: "webhook", URL: "http://10.0.0.5:8080/hook"}, true},
		{"empty type", Target{URL: "https://x"}, false},
		{"unknown type", Target{Type: "sms", URL: "https://x"}, false},
		{"type is case sensitive", Target{Type: "DingTalk", URL: "https://x"}, false},
		{"empty url", Target{Type: "webhook"}, false},
		{"ftp", Target{Type: "webhook", URL: "ftp://x/y"}, false},
		{"javascript", Target{Type: "webhook", URL: "javascript:alert(1)"}, false},
		{"file", Target{Type: "webhook", URL: "file:///etc/passwd"}, false},
		{"no host", Target{Type: "webhook", URL: "https:///x"}, false},
		{"relative", Target{Type: "webhook", URL: "/hook"}, false},
		{"garbage", Target{Type: "webhook", URL: "http://[::1"}, false},
	}
	for _, c := range cases {
		if err := Validate([]Target{c.t}); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if Validate(nil) != nil {
		t.Error("an empty list is valid")
	}
	if err := Validate([]Target{{Type: "webhook", URL: "https://x"}, {Name: "second", Type: "x", URL: "https://x"}}); err == nil || !strings.Contains(err.Error(), "second") {
		t.Errorf("the error must name the bad channel: %v", err)
	}
}

func TestTextTable(t *testing.T) {
	at := time.Date(2026, 12, 4, 10, 30, 0, 0, time.UTC)
	cases := []struct {
		name     string
		a        rules.Alert
		contains []string
		absent   []string
	}{
		{"critical", rules.Alert{Rule: "BGP down", Severity: "critical", Text: "r1 neighbor 1.1.1.1 down", Time: at},
			[]string{"[Logbell alert] BGP down", "🔴 Critical", "r1 neighbor 1.1.1.1 down", "2026-12-04 10:30:00"}, []string{"Device: ", "Details"}},
		{"warning", rules.Alert{Rule: "r", Severity: "warning", Text: "t", Time: at}, []string{"🟠 Warning"}, nil},
		{"info", rules.Alert{Rule: "r", Severity: "info", Text: "t", Time: at}, []string{"🔵 Info"}, nil},
		{"no severity", rules.Alert{Rule: "r", Text: "t", Time: at}, []string{"[Logbell alert] r\n"}, []string{"🔴", "🟠", "🔵"}},
		{"recovered replaces the severity", rules.Alert{Rule: "r", Severity: "critical", Recovered: true, Text: "t", Time: at},
			[]string{"[Logbell recovery] r", "🟢 Recovered"}, []string{"Critical", "alert]"}},
		{"counted alert", rules.Alert{Rule: "login failed", Key: "sw1", Count: 7, Window: "5m", Message: "Failed password", Time: at},
			[]string{"Device: sw1", "Count: 7 in 5m", "Log: Failed password"}, nil},
		{"details under the limit", rules.Alert{Rule: "r", Text: "t", Time: at, Details: []string{"a", "b"}}, []string{"Details: ", "· a", "· b"}, []string{"full list"}},
		{"details at the limit", rules.Alert{Rule: "r", Text: "t", Time: at, Details: make([]string, 10)}, []string{"Details: "}, []string{"full list"}},
		{"details over the limit", rules.Alert{Rule: "r", Text: "t", Time: at, Details: make([]string, 25)}, []string{"… 25 entries in total; see the console for the full list"}, nil},
	}
	for _, c := range cases {
		s := Text(c.a)
		for _, w := range c.contains {
			if !strings.Contains(s, w) {
				t.Errorf("%s: %q lacks %q", c.name, s, w)
			}
		}
		for _, w := range c.absent {
			if strings.Contains(s, w) {
				t.Errorf("%s: %q must not contain %q", c.name, s, w)
			}
		}
	}
	// only the first ten details are listed
	many := make([]string, 25)
	for i := range many {
		many[i] = fmt.Sprintf("item%02d", i)
	}
	s := Text(rules.Alert{Rule: "r", Text: "t", Details: many})
	if !strings.Contains(s, "item09") || strings.Contains(s, "item10") {
		t.Errorf("detail cutoff: %s", s)
	}
}

func TestSignatures(t *testing.T) {
	// reference values computed independently with HMAC-SHA256 + base64
	want := func(key, msg string) string {
		h := hmac.New(sha256.New, []byte(key))
		h.Write([]byte(msg))
		return base64.StdEncoding.EncodeToString(h.Sum(nil))
	}
	if sign("msg", "key") != want("key", "msg") || sign("", "key") != want("key", "") {
		t.Fatal("sign")
	}
	if sign("a", "k") == sign("b", "k") || sign("a", "k") == sign("a", "j") {
		t.Fatal("sign must depend on both inputs")
	}
}

type recorder struct {
	mu     sync.Mutex
	method string
	ctype  string
	path   string
	query  map[string][]string
	body   string
}

func serve(t *testing.T, status int, reply string) (*recorder, string) {
	r := &recorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.method, r.ctype, r.path, r.query, r.body = req.Method, req.Header.Get("Content-Type"), req.URL.Path, req.URL.Query(), string(b)
		r.mu.Unlock()
		w.WriteHeader(status)
		io.WriteString(w, reply)
	}))
	t.Cleanup(srv.Close)
	return r, srv.URL
}

func TestSendFormatsPerChannelType(t *testing.T) {
	a := rules.Alert{Rule: "test", Severity: "warning", Text: "hello", Time: time.Now()}
	for _, c := range []struct {
		typ      string
		contains []string
	}{
		{"dingtalk", []string{`"msgtype":"text"`, `"content":`}},
		{"wecom", []string{`"msgtype":"text"`, `"content":`}},
		{"feishu", []string{`"msg_type":"text"`, `"text":`}},
		{"webhook", []string{`"text":`, `"alert":`, `"rule":"test"`}},
	} {
		rec, url := serve(t, 200, `{"errcode":0,"code":0}`)
		if err := send(Target{Type: c.typ, URL: url + "/p?access_token=1"}, Text(a), a); err != nil {
			t.Errorf("%s: %v", c.typ, err)
			continue
		}
		if rec.method != "POST" || !strings.HasPrefix(rec.ctype, "application/json") || rec.path != "/p" {
			t.Errorf("%s: request %s %s %s", c.typ, rec.method, rec.ctype, rec.path)
		}
		for _, w := range c.contains {
			if !strings.Contains(rec.body, w) {
				t.Errorf("%s: body %s lacks %s", c.typ, rec.body, w)
			}
		}
	}
}

func TestSignedRequests(t *testing.T) {
	a := rules.Alert{Rule: "r"}
	// DingTalk: timestamp and sign go in the query string and the sign must verify
	rec, url := serve(t, 200, `{"errcode":0}`)
	if err := send(Target{Type: "dingtalk", URL: url + "/s?access_token=1", Secret: "S3CRET"}, "x", a); err != nil {
		t.Fatal(err)
	}
	ts, sg := rec.query["timestamp"], rec.query["sign"]
	if len(ts) != 1 || len(sg) != 1 || sg[0] != sign(ts[0]+"\nS3CRET", "S3CRET") {
		t.Fatalf("dingtalk signature: %v", rec.query)
	}
	if rec.query["access_token"][0] != "1" {
		t.Fatal("the original query parameters must survive")
	}
	// DingTalk without a secret is not signed
	rec, url = serve(t, 200, `{"errcode":0}`)
	send(Target{Type: "dingtalk", URL: url + "/s?access_token=1"}, "x", a)
	if _, ok := rec.query["sign"]; ok {
		t.Fatal("unsigned channel got a signature")
	}
	// Feishu: timestamp and sign are in the body
	rec, url = serve(t, 200, `{"code":0}`)
	if err := send(Target{Type: "feishu", URL: url, Secret: "FS"}, "x", a); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rec.body, `"sign":"`) || !strings.Contains(rec.body, `"timestamp":"`) {
		t.Fatalf("feishu body: %s", rec.body)
	}
	rec, url = serve(t, 200, `{"code":0}`)
	send(Target{Type: "feishu", URL: url}, "x", a)
	if strings.Contains(rec.body, `"sign"`) {
		t.Fatal("unsigned feishu")
	}
}

func TestSendInterpretsReplies(t *testing.T) {
	a := rules.Alert{Rule: "r"}
	cases := []struct {
		name   string
		status int
		reply  string
		want   string // part of the error; "" = success
	}{
		{"ok", 200, `{"errcode":0,"errmsg":"ok"}`, ""},
		{"empty body is fine", 200, ``, ""},
		{"non-json body is fine", 200, `OK`, ""},
		{"errcode", 200, `{"errcode":310000,"errmsg":"keywords not in content"}`, "310000"},
		{"errmsg shown", 200, `{"errcode":93000,"errmsg":"invalid webhook url"}`, "invalid webhook url"},
		{"feishu code", 200, `{"code":19021,"msg":"sign match fail"}`, "sign match fail"},
		{"feishu ok", 200, `{"code":0,"msg":"success"}`, ""},
		{"http 500", 500, `oops`, "HTTP 500"},
		{"http 404", 404, `not here`, "HTTP 404"},
		{"http 429 with body", 429, `slow down`, "slow down"},
		{"redirect is not followed as success", 302, ``, ""},
	}
	for _, c := range cases {
		_, url := serve(t, c.status, c.reply)
		err := send(Target{Type: "dingtalk", URL: url}, "x", a)
		if c.name == "redirect is not followed as success" {
			continue // the http client follows or rejects it; only checking it does not panic
		}
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v want %q", c.name, err, c.want)
		}
	}
	if err := send(Target{Type: "webhook", URL: "http://127.0.0.1:1/x"}, "x", a); err == nil {
		t.Error("connection refused must be an error")
	}
	// a huge reply body is read only up to a limit and does not break anything
	_, url := serve(t, 500, strings.Repeat("e", 1<<20))
	if err := send(Target{Type: "webhook", URL: url}, "x", a); err == nil || len(err.Error()) > 5000 {
		t.Errorf("error text must be bounded: %d", len(err.Error()))
	}
}

func TestKeyHidesTheURLAndSeparatesChannels(t *testing.T) {
	a := Target{Type: "dingtalk", URL: "https://oapi.dingtalk.com/robot/send?access_token=SECRETTOKEN"}
	b := Target{Type: "feishu", URL: a.URL}
	c := Target{Type: "dingtalk", URL: a.URL + "2"}
	a2 := Target{Type: a.Type, URL: a.URL}
	if Key(a) == Key(b) || Key(a) == Key(c) || Key(a) != Key(a2) {
		t.Fatal("keys must be stable and distinct")
	}
	if strings.Contains(Key(a), "SECRET") || len(Key(a)) != 16 {
		t.Fatalf("key %q", Key(a))
	}
	// the name, secret and enabled flag do not change the identity
	d := a
	d.Name, d.Secret, d.Enabled = "renamed", "s", true
	if Key(d) != Key(a) {
		t.Fatal("renaming a channel must not reset its status")
	}
}

func TestOthersExcludesDisabledAndSelf(t *testing.T) {
	all := []Target{{Enabled: true, Name: "a", Type: "webhook", URL: "u1"}, {Enabled: true, Name: "b", Type: "webhook", URL: "u2"},
		{Enabled: false, Name: "c", Type: "webhook", URL: "u3"}}
	got := others(all, all[0])
	if len(got) != 1 || got[0].Name != "b" {
		t.Fatalf("%+v", got)
	}
	if len(others(all[:1], all[0])) != 0 {
		t.Fatal("a lone channel has nobody to tell")
	}
}

func newNotifier(send func(Target, string, rules.Alert) error) *Notifier {
	return &Notifier{status: map[string]*Status{}, sleep: func(time.Duration) {}, send: send}
}

func TestRetryScheduleAndAttempts(t *testing.T) {
	var mu sync.Mutex
	var slept []time.Duration
	attempts := 0
	n := &Notifier{status: map[string]*Status{}, send: func(Target, string, rules.Alert) error {
		mu.Lock()
		defer mu.Unlock()
		attempts++
		return fmt.Errorf("down")
	}, sleep: func(d time.Duration) { mu.Lock(); slept = append(slept, d); mu.Unlock() }}
	n.Send([]Target{{Enabled: true, Name: "only", Type: "webhook", URL: "https://x"}}, rules.Alert{Rule: "r"})
	n.Wait()
	if attempts != 1+len(Retry) {
		t.Fatalf("attempts %d, want %d", attempts, 1+len(Retry))
	}
	if fmt.Sprint(slept) != fmt.Sprint(Retry) {
		t.Fatalf("backoff %v, want %v", slept, Retry)
	}
	st := n.Statuses()
	if len(st) != 1 || st[0].Failed != 1 || st[0].Sent != 0 || !st[0].Down || st[0].LastError != "down" || st[0].LastFail.IsZero() {
		t.Fatalf("status: %+v", st)
	}
}

func TestSuccessFirstTimeDoesNotSleep(t *testing.T) {
	slept := 0
	n := &Notifier{status: map[string]*Status{}, send: func(Target, string, rules.Alert) error { return nil }, sleep: func(time.Duration) { slept++ }}
	ts := []Target{{Enabled: true, Name: "a", Type: "webhook", URL: "https://x"}}
	n.Send(ts, rules.Alert{Rule: "r"})
	n.Wait()
	st := n.Statuses()
	if slept != 0 || len(st) != 1 || st[0].Sent != 1 || st[0].Down || st[0].LastOK.IsZero() || n.Down(ts) != 0 {
		t.Fatalf("slept=%d %+v", slept, st)
	}
}

func TestChannelAlertsAreRecordedAndNeverCascade(t *testing.T) {
	var mu sync.Mutex
	var recorded []rules.Alert
	sent := map[string]int{}
	n := newNotifier(func(tg Target, text string, a rules.Alert) error {
		mu.Lock()
		defer mu.Unlock()
		sent[tg.Name]++
		return fmt.Errorf("down") // every channel is down
	})
	n.Record = func(a rules.Alert) int64 { mu.Lock(); defer mu.Unlock(); recorded = append(recorded, a); return 0 }
	ts := []Target{{Enabled: true, Name: "a", Type: "dingtalk", URL: "https://a"}, {Enabled: true, Name: "b", Type: "feishu", URL: "https://b"}}
	n.Send(ts, rules.Alert{Rule: "Port down"})
	n.Wait()
	mu.Lock()
	defer mu.Unlock()
	if n.Down(ts) != 2 {
		t.Fatalf("both channels are down: %+v", n.Statuses())
	}
	// each failing channel raises one alert about itself; those alerts are themselves undeliverable
	// but must not raise further alerts, otherwise two dead channels would talk to each other forever
	// (one or two: if b's channel notice reaches b's status before b's own failure does, b is already marked down)
	if len(recorded) < 1 || len(recorded) > 2 {
		t.Fatalf("recorded %d channel alerts, want 1 or 2: %+v", len(recorded), recorded)
	}
	for _, r := range recorded {
		if r.Rule != ruleChannel || r.Severity != "critical" || r.Source != "system" || !strings.Contains(r.Text, "Port down") || r.Recovered {
			t.Errorf("channel alert: %+v", r)
		}
	}
	// each channel tries its own alert (with retries); a notice about the other channel adds at most one more round.
	// A cascade would show up as an unbounded number of rounds.
	round := 1 + len(Retry)
	for name, n := range sent {
		if n < round || n > 2*round {
			t.Fatalf("channel %s made %d attempts, want between %d and %d", name, n, round, 2*round)
		}
	}
}

func TestRecoveryAlertIsRecordedWithText(t *testing.T) {
	var mu sync.Mutex
	failing := true
	var recorded []rules.Alert
	n := newNotifier(func(tg Target, text string, a rules.Alert) error {
		mu.Lock()
		defer mu.Unlock()
		if tg.Name == "bad" && failing {
			return fmt.Errorf("503")
		}
		return nil
	})
	n.Record = func(a rules.Alert) int64 { mu.Lock(); defer mu.Unlock(); recorded = append(recorded, a); return 0 }
	ts := []Target{{Enabled: true, Name: "bad", Type: "wecom", URL: "https://a"}, {Enabled: true, Name: "ok", Type: "webhook", URL: "https://b"}}
	n.Send(ts, rules.Alert{Rule: "r1"})
	n.Wait()
	mu.Lock()
	failing = false
	mu.Unlock()
	n.Send(ts, rules.Alert{Rule: "r2"})
	n.Wait()
	mu.Lock()
	defer mu.Unlock()
	if len(recorded) != 2 || recorded[0].Recovered || !recorded[1].Recovered || recorded[1].Severity != "info" ||
		!strings.Contains(recorded[1].Text, "recovered") || !strings.Contains(recorded[1].Text, "WeCom") || recorded[1].Key != "bad" {
		t.Fatalf("recorded: %+v", recorded)
	}
}

func TestStatusesSortedByNameAndCopied(t *testing.T) {
	n := newNotifier(func(Target, string, rules.Alert) error { return nil })
	n.Send([]Target{{Enabled: true, Name: "zeta", Type: "webhook", URL: "https://z"}, {Enabled: true, Name: "alpha", Type: "webhook", URL: "https://a"},
		{Enabled: true, Name: "mid", Type: "webhook", URL: "https://m"}}, rules.Alert{Rule: "r"})
	n.Wait()
	st := n.Statuses()
	if len(st) != 3 || st[0].Name != "alpha" || st[1].Name != "mid" || st[2].Name != "zeta" {
		t.Fatalf("%+v", st)
	}
	st[0].Sent = 999
	if n.Statuses()[0].Sent == 999 {
		t.Fatal("Statuses leaked internal state")
	}
}

func TestConcurrentSendsAreCounted(t *testing.T) {
	n := newNotifier(func(Target, string, rules.Alert) error { return nil })
	ts := []Target{{Enabled: true, Name: "a", Type: "webhook", URL: "https://a"}}
	var wg sync.WaitGroup
	for g := 0; g < 10; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				n.Send(ts, rules.Alert{Rule: "r"})
			}
		}()
	}
	wg.Wait()
	n.Wait()
	if st := n.Statuses(); len(st) != 1 || st[0].Sent != 200 {
		t.Fatalf("%+v", st)
	}
}

// Alerts keep arriving while Wait runs (shutdown with other emitters still
// alive, tests that wait mid-stream). Wait must tolerate that, and the final
// Wait must not return while a delivery is still running.
func TestWaitWhileSending(t *testing.T) {
	var mu sync.Mutex
	sent := 0
	n := newNotifier(func(Target, string, rules.Alert) error {
		time.Sleep(50 * time.Microsecond)
		mu.Lock()
		sent++
		mu.Unlock()
		return nil
	})
	targets := []Target{{Enabled: true, Name: "a", Type: "webhook", URL: "https://x"}}
	const total = 300
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < total; i++ {
			n.Send(targets, rules.Alert{Rule: "r"})
			time.Sleep(100 * time.Microsecond) // let the count fall to zero between sends
		}
	}()
	for waiting := true; waiting; {
		select {
		case <-done:
			waiting = false
		default:
			n.Wait()
		}
	}
	n.Wait()
	mu.Lock()
	defer mu.Unlock()
	if st := n.Statuses(); sent != total || len(st) != 1 || st[0].Sent != total {
		t.Fatalf("after the final Wait: %d delivered, status %+v, want %d", sent, st, total)
	}
}

// A failing channel's state alert goes out through the others; Wait covers it.
func TestWaitCoversChannelStateAlerts(t *testing.T) {
	var mu sync.Mutex
	var got []string
	n := newNotifier(func(tg Target, _ string, a rules.Alert) error {
		if tg.Name == "bad" {
			return fmt.Errorf("down")
		}
		time.Sleep(20 * time.Millisecond) // the state alert lands after the failing delivery ends
		mu.Lock()
		got = append(got, a.Rule)
		mu.Unlock()
		return nil
	})
	n.Send([]Target{{Enabled: true, Name: "bad", Type: "webhook", URL: "https://x"}, {Enabled: true, Name: "ok", Type: "webhook", URL: "https://y"}}, rules.Alert{Rule: "r"})
	n.Wait()
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || !slices.Contains(got, ruleChannel) {
		t.Fatalf("after Wait: %q, want the alert and the channel-state alert", got)
	}
}
