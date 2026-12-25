package notify

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

type hook struct {
	mu   sync.Mutex
	reqs []*http.Request
	body []map[string]any
	resp string
}

func newHook(t *testing.T, resp string) (*hook, *httptest.Server) {
	h := &hook{resp: resp}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		json.Unmarshal(b, &m)
		h.mu.Lock()
		h.reqs, h.body = append(h.reqs, r), append(h.body, m)
		h.mu.Unlock()
		io.WriteString(w, h.resp)
	}))
	t.Cleanup(srv.Close)
	return h, srv
}

func TestValidate(t *testing.T) {
	if Validate([]Target{{Name: "a", Type: "dingtalk", URL: "https://x/y"}}) != nil {
		t.Fatal("a valid configuration should pass")
	}
	for _, bad := range []Target{{Type: "sms", URL: "https://x"}, {Type: "webhook", URL: "ftp://x"}, {Type: "webhook", URL: "https://"}} {
		if Validate([]Target{bad}) == nil {
			t.Errorf("should reject %+v", bad)
		}
	}
}

func TestDingTalkSignAndError(t *testing.T) {
	h, srv := newHook(t, `{"errcode":0,"errmsg":"ok"}`)
	tg := Target{Type: "dingtalk", URL: srv.URL + "/robot/send?access_token=x", Secret: "SEC1"}
	if err := SendTest(tg); err != nil {
		t.Fatal(err)
	}
	q := h.reqs[0].URL.Query()
	if q.Get("timestamp") == "" || q.Get("sign") == "" {
		t.Fatalf("signing parameters missing: %v", q)
	}
	if h.body[0]["msgtype"] != "text" {
		t.Fatalf("message format: %v", h.body[0])
	}
	// HTTP 200 with a non-zero errcode is also a failure
	h.resp = `{"errcode":310000,"errmsg":"sign not match"}`
	if err := SendTest(tg); err == nil || !strings.Contains(err.Error(), "310000") {
		t.Fatalf("should report the DingTalk error: %v", err)
	}
}

func TestFeishuWecomWebhook(t *testing.T) {
	h, srv := newHook(t, `{"code":0}`)
	for _, ty := range []string{"feishu", "wecom", "webhook"} {
		if err := SendTest(Target{Type: ty, URL: srv.URL, Secret: "s"}); err != nil {
			t.Fatalf("%s: %v", ty, err)
		}
	}
	if h.body[0]["sign"] == nil || h.body[0]["msg_type"] != "text" {
		t.Fatalf("Feishu signing: %v", h.body[0])
	}
	if h.body[2]["alert"] == nil {
		t.Fatal("generic Webhook should include the structured alert")
	}
	h.resp = `{"code":19021,"msg":"sign match fail"}`
	if err := SendTest(Target{Type: "feishu", URL: srv.URL}); err == nil {
		t.Fatal("a non-zero Feishu code should fail")
	}
}

func TestHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	if err := SendTest(Target{Type: "webhook", URL: srv.URL}); err == nil {
		t.Fatal("HTTP 500 should fail")
	}
}

func TestSendSkipsDisabled(t *testing.T) {
	h, srv := newHook(t, `{}`)
	Send([]Target{{Type: "webhook", URL: srv.URL, Enabled: false}, {Type: "webhook", URL: srv.URL, Enabled: true}}, rules.Alert{Rule: "r"})
	Default.Wait()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		h.mu.Lock()
		n := len(h.reqs)
		h.mu.Unlock()
		if n == 1 {
			time.Sleep(100 * time.Millisecond)
			h.mu.Lock()
			n = len(h.reqs)
			h.mu.Unlock()
			if n != 1 {
				t.Fatalf("should send only to enabled channels, sent %d times", n)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("not sent")
}

func TestText(t *testing.T) {
	a := rules.Alert{Rule: "board fault", Severity: "critical", Text: "x", Details: make([]string, 15)}
	s := Text(a)
	if !strings.Contains(s, "Critical") || !strings.Contains(s, "15 entries in total") {
		t.Fatalf("text: %s", s)
	}
	a = rules.Alert{Rule: "r", Recovered: true, Text: "ok"}
	if !strings.Contains(Text(a), "Recovered") {
		t.Fatal("recovery notification title")
	}
	if !strings.Contains(Text(rules.Alert{Rule: "r", Key: "sw1", Count: 3, Window: "5m", Message: "m"}), "3 in 5m") {
		t.Fatal("counted-alert text")
	}
}

func TestRetryAndChannelDown(t *testing.T) {
	var mu sync.Mutex
	got := map[string][]string{} // channel -> rule names received
	fail := map[string]int{"bad": 99, "flaky": 2}
	n := &Notifier{status: map[string]*Status{}, sleep: func(time.Duration) {},
		send: func(tg Target, text string, a rules.Alert) error {
			mu.Lock()
			defer mu.Unlock()
			if fail[tg.Name] > 0 {
				fail[tg.Name]--
				return fmt.Errorf("timeout")
			}
			got[tg.Name] = append(got[tg.Name], a.Rule)
			return nil
		}}
	ts := []Target{{Enabled: true, Name: "bad", Type: "dingtalk", URL: "https://a"},
		{Enabled: true, Name: "flaky", Type: "feishu", URL: "https://b"},
		{Enabled: true, Name: "good", Type: "wecom", URL: "https://c"}}
	n.Send(ts, rules.Alert{Rule: "Port down"})
	n.Wait()
	if fmt.Sprint(got["flaky"]) != "[Port down Notification channel failure]" && fmt.Sprint(got["flaky"]) != "[Notification channel failure Port down]" {
		t.Fatalf("the channel that failed twice should deliver after retry and receive the bad-failure alert: %v", got["flaky"])
	}
	if len(got["good"]) != 2 {
		t.Fatalf("the healthy channel should receive the original alert and the channel-failure alert: %v", got["good"])
	}
	if n.Down(ts) != 1 {
		t.Fatalf("there should be 1 failing channel: %+v", n.Statuses())
	}
	// further failures while already down are not reported again
	n.Send(ts, rules.Alert{Rule: "r2"})
	n.Wait()
	if len(got["good"]) != 3 {
		t.Fatalf("channel failure should not be reported twice: %v", got["good"])
	}
	// recovery
	mu.Lock()
	fail["bad"] = 0
	mu.Unlock()
	n.Send(ts, rules.Alert{Rule: "r3"})
	n.Wait()
	// The original alert and the channel-recovery notice come from different goroutines in no fixed order: the last two just need to be these two
	mu.Lock()
	tail := append([]string(nil), got["good"][len(got["good"])-2:]...)
	mu.Unlock()
	if n.Down(ts) != 0 || !(tail[0] == ruleChannel && tail[1] == "r3" || tail[0] == "r3" && tail[1] == ruleChannel) {
		t.Fatalf("recovery should be notified: %v %+v", got["good"], n.Statuses())
	}
	for _, s := range n.Statuses() {
		if strings.Contains(s.Key, "https") {
			t.Fatal("state should not contain the address")
		}
	}
}
