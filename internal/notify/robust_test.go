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
	"unicode/utf8"

	"github.com/githubflyideas/logbell/internal/rules"
)

func reply(t *testing.T, status int, body string, hdr map[string]string) (*httptest.Server, *int) {
	t.Helper()
	n := 0
	var mu sync.Mutex
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		mu.Unlock()
		for k, v := range hdr {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	t.Cleanup(s.Close)
	return s, &n
}

// Run a full delivery (with retries), returning the attempt count, each wait, and the final state.
func runDeliver(t *testing.T, tg Target) (attempts int, waits []time.Duration, st Status) {
	t.Helper()
	var mu sync.Mutex
	n := &Notifier{status: map[string]*Status{}, sleep: func(d time.Duration) { mu.Lock(); waits = append(waits, d); mu.Unlock() },
		send: func(t Target, text string, a rules.Alert) error { attempts++; return send(t, text, a) }}
	n.Send([]Target{tg}, rules.Alert{Rule: "Port down", Key: "sw1", Message: "x", Count: 1, Window: "5m"})
	n.Wait()
	sts := n.Statuses()
	if len(sts) != 1 {
		t.Fatalf("state: %+v", sts)
	}
	return attempts, waits, sts[0]
}

// Failures where the service clearly says "wrong token / keyword mismatch" are pointless to retry: send once, no waiting.
func TestPermanentFailureIsNotRetried(t *testing.T) {
	for _, c := range []struct{ typ, body string }{
		{"dingtalk", `{"errcode":310000,"errmsg":"keywords not in content"}`},
		{"wecom", `{"errcode":93000,"errmsg":"invalid webhook url"}`},
		{"feishu", `{"code":19024,"msg":"Key Words Not Found"}`},
	} {
		s, hits := reply(t, 200, c.body, nil)
		attempts, waits, st := runDeliver(t, Target{Enabled: true, Name: c.typ, Type: c.typ, URL: s.URL + "/hook?access_token=SECRETTOKEN123"})
		if attempts != 1 || *hits != 1 || len(waits) != 0 {
			t.Errorf("%s: permanent failure should send only once: %d attempts, %d requests, waits %v", c.typ, attempts, *hits, waits)
		}
		if !st.Down || st.LastError == "" {
			t.Errorf("%s: should still be marked failing with the reason recorded: %+v", c.typ, st)
		}
	}
}

// Other error codes (temporary) retry as usual until exhausted.
func TestUnknownCodeIsRetried(t *testing.T) {
	s, hits := reply(t, 200, `{"errcode":999999,"errmsg":"busy"}`, nil)
	attempts, waits, _ := runDeliver(t, Target{Enabled: true, Name: "d", Type: "dingtalk", URL: s.URL + "/h"})
	if attempts != 1+len(Retry) || *hits != attempts || fmt.Sprint(waits) != fmt.Sprint(Retry) {
		t.Fatalf("unknown error codes retry as temporary failures: %d attempts, waits %v", attempts, waits)
	}
}

// Rate limit: wait as long as the service asks (no shorter than the original interval, no longer than the cap).
func TestRateLimitWaitIsHonoured(t *testing.T) {
	s, _ := reply(t, 200, `{"errcode":45009,"errmsg":"api freq out of limit"}`, nil)
	_, waits, _ := runDeliver(t, Target{Enabled: true, Name: "w", Type: "wecom", URL: s.URL + "/h"})
	if len(waits) != len(Retry) || waits[0] != time.Minute {
		t.Fatalf("45009 asks for a 1-minute wait, got %v", waits)
	}
	if waits[2] != maxRetryWait {
		t.Errorf("when the original 2-minute interval is longer, use it: %v", waits)
	}
	s2, _ := reply(t, 429, `{}`, map[string]string{"Retry-After": "7"})
	_, waits, _ = runDeliver(t, Target{Enabled: true, Name: "h", Type: "webhook", URL: s2.URL})
	if waits[0] != 7*time.Second {
		t.Errorf("Retry-After: 7 should wait 7 seconds: %v", waits)
	}
	s3, _ := reply(t, 429, `{}`, map[string]string{"Retry-After": "86400"})
	if _, waits, _ = runDeliver(t, Target{Enabled: true, Name: "h", Type: "webhook", URL: s3.URL}); waits[0] != maxRetryWait {
		t.Errorf("even a one-day requested wait waits only the cap: %v", waits)
	}
}

// 4xx (wrong address, rejected) does not retry; 5xx does.
func TestHTTPStatusClasses(t *testing.T) {
	for status, wantAttempts := range map[int]int{400: 1, 401: 1, 403: 1, 404: 1, 410: 1, 413: 1, 422: 1, 500: 1 + len(Retry), 502: 1 + len(Retry), 503: 1 + len(Retry), 408: 1 + len(Retry)} {
		s, _ := reply(t, status, ``, nil)
		attempts, _, _ := runDeliver(t, Target{Enabled: true, Name: "h", Type: "webhook", URL: s.URL})
		if attempts != wantAttempts {
			t.Errorf("HTTP %d: %d attempts, want %d", status, attempts, wantAttempts)
		}
	}
}

// Redirects are not followed: the second host receives no request, and the error explains why.
func TestRedirectIsNotFollowed(t *testing.T) {
	other, otherHits := reply(t, 200, `{}`, nil)
	redir, _ := reply(t, 302, ``, map[string]string{"Location": other.URL + "/stolen"})
	attempts, _, st := runDeliver(t, Target{Enabled: true, Name: "h", Type: "webhook", URL: redir.URL + "/hook"})
	if *otherHits != 0 {
		t.Fatalf("the redirect target should not receive the message: %d", *otherHits)
	}
	if attempts != 1 || !strings.Contains(st.LastError, "redirect") {
		t.Errorf("should try only once and explain the redirect: %d %q", attempts, st.LastError)
	}
}

// Error messages must contain neither the token from the Webhook address nor the signing secret.
func TestErrorsNeverCarryCredentials(t *testing.T) {
	s, _ := reply(t, 200, `{"errcode":310000,"errmsg":"sign error, secret=SECR3TSIGNKEY"}`, nil)
	tg := Target{Enabled: true, Name: "d", Type: "dingtalk", URL: s.URL + "/robot/send?access_token=TOKEN-ABCDEF", Secret: "SECR3TSIGNKEY"}
	_, _, st := runDeliver(t, tg)
	for _, leak := range []string{"TOKEN-ABCDEF", "SECR3TSIGNKEY", "access_token"} {
		if strings.Contains(st.LastError, leak) {
			t.Errorf("error in state leaked %q: %s", leak, st.LastError)
		}
	}
	// When the connection fails, Go's error carries the full address
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL + "/robot/send?access_token=TOKEN-ZZZ999"
	dead.Close()
	err := SendTest(Target{Enabled: true, Name: "d", Type: "feishu", URL: url})
	if err == nil || strings.Contains(err.Error(), "TOKEN-ZZZ999") || strings.Contains(err.Error(), "access_token") {
		t.Fatalf("network error should not carry the token: %v", err)
	}
}

// Overlong messages shrink to the service limit, still deliver, and say they were truncated; Chinese text is not split into mojibake.
func TestLongMessagesAreFitted(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m struct {
			Text struct {
				Content string `json:"content"`
			} `json:"text"`
		}
		json.Unmarshal(b, &m)
		got = m.Text.Content
		io.WriteString(w, `{"errcode":0}`)
	}))
	defer srv.Close()
	var details []string
	for i := 0; i < 200; i++ {
		details = append(details, fmt.Sprintf("Port Gi1/0/%d changed state to down, the peer device does not respond", i))
	}
	a := rules.Alert{Rule: "Batch port down", Key: "sw1", Text: strings.Repeat("A very long explanation.", 3), Details: details, Time: time.Now()}
	if err := send(Target{Type: "wecom", URL: srv.URL}, strings.Repeat("Port down\n", 400), a); err != nil {
		t.Fatal(err)
	}
	if len(got) > textLimits["wecom"].bytes || !utf8.ValidString(got) || !strings.Contains(got, "truncated") {
		t.Fatalf("WeCom limit is 2048 bytes: %d bytes, valid UTF-8=%v, %q", len(got), utf8.ValidString(got), got[max(0, len(got)-60):])
	}
}

func TestFit(t *testing.T) {
	if got := fit("wecom", "short message"); got != "short message" {
		t.Errorf("within the limit, unchanged: %q", got)
	}
	if got := fit("webhook", strings.Repeat("x", 100000)); len(got) != 100000 {
		t.Error("types without a limit are not truncated")
	}
	one := strings.Repeat("x", 3000) // single overlong line: truncated directly
	got := fit("wecom", one)
	if len(got) > 2048 || !strings.HasSuffix(got, "…") || !utf8.ValidString(got) {
		t.Errorf("single overlong line: %d %v", len(got), utf8.ValidString(got))
	}
	multi := strings.Repeat("a very long alert on the first line\n", 900)
	got = fit("dingtalk", multi)
	if len(got) > 18000 || !strings.Contains(got, "truncated") || !strings.HasPrefix(got, "a very long alert on the first line\n") {
		t.Errorf("multiple lines: drop the later lines first: %d", len(got))
	}
	if cutTo(limit{bytes: 1}, "abc") != "" {
		t.Error("a limit smaller than the ellipsis outputs no partial character")
	}
}

func TestRetryAfterForms(t *testing.T) {
	h := func(v string) http.Header { x := http.Header{}; x.Set("Retry-After", v); return x }
	if d := retryAfter(h("3"), nil); d != 3*time.Second {
		t.Errorf("seconds: %v", d)
	}
	if d := retryAfter(h("1.5"), nil); d != 1500*time.Millisecond {
		t.Errorf("fractional seconds: %v", d)
	}
	if d := retryAfter(h(time.Now().Add(40*time.Second).UTC().Format(http.TimeFormat)), nil); d < 30*time.Second || d > 41*time.Second {
		t.Errorf("date: %v", d)
	}
	if d := retryAfter(http.Header{}, []byte(`{"retry_after": 4}`)); d != 4*time.Second {
		t.Errorf("body field: %v", d)
	}
	if d := retryAfter(http.Header{}, []byte(`{"parameters":{"retry_after": 9}}`)); d != 9*time.Second {
		t.Errorf("nested field: %v", d)
	}
	if d := retryAfter(h("garbage"), []byte(`not json`)); d != 0 {
		t.Errorf("unparseable means 0: %v", d)
	}
}

func TestReplyReason(t *testing.T) {
	for in, want := range map[string]string{
		`{"message":"bad  token"}`:                   "bad token",
		`{"errors":["first","second"]}`:              "first",
		`{"error":{"message":"nested"}}`:             "nested",
		`{"unrelated":1}`:                            "",
		`plain   text reason`:                        "plain text reason",
		`<html><body>502</body></html>`:              "",
		``:                                           "",
		`{"msg":"` + strings.Repeat("x", 300) + `"}`: strings.Repeat("x", 160) + "…",
	} {
		if got := replyReason([]byte(in)); got != want {
			t.Errorf("%q => %q want %q", in, got, want)
		}
	}
}

func TestScrub(t *testing.T) {
	got := scrub(`Post "https://oapi.dingtalk.com/robot/send?access_token=abc123": dial tcp: lookup failed; bot123456:AAH-xyz_9 key=sekrit-value`, "sekrit-value")
	for _, leak := range []string{"abc123", "access_token", "AAH-xyz_9", "sekrit-value", "/robot/send"} {
		if strings.Contains(got, leak) {
			t.Errorf("leaked %q: %s", leak, got)
		}
	}
	if !strings.Contains(got, "https://oapi.dingtalk.com/…") || !strings.Contains(got, "dial tcp") {
		t.Errorf("should keep the host and the error reason: %s", got)
	}
	if got := scrub("x", "ab"); got != "x" {
		t.Errorf("too-short secrets are not replaced (to avoid false hits): %q", got)
	}
	if got := scrub(strings.Repeat("x", 400)); len(got) > 310 || !utf8.ValidString(got) {
		t.Errorf("overlong text is truncated without mojibake: %d", len(got))
	}
	for in, want := range map[string]string{"http://h/p": "http://h/…", "http://h": "http://h", "http://h/": "http://h", "::bad": "(url)", "": "(url)"} {
		if got := redactURL(in); got != want {
			t.Errorf("redactURL(%q)=%q want %q", in, got, want)
		}
	}
}

func TestFailureHelpers(t *testing.T) {
	if isPermanent(fmt.Errorf("x")) || retryWait(fmt.Errorf("x")) != 0 {
		t.Error("a plain error is neither permanent nor carries a wait")
	}
	f := codeFailure("dingtalk", "130101", "send too fast")
	if f.permanent || f.retryAfter != time.Minute || !strings.Contains(f.Error(), "130101") {
		t.Errorf("%+v", f)
	}
	if f := codeFailure("dingtalk", "0000", "?"); f.permanent || f.retryAfter != 0 {
		t.Errorf("unknown codes are treated as temporary: %+v", f)
	}
	wrapped := fmt.Errorf("outer: %w", &failure{msg: "m", permanent: true})
	if !isPermanent(wrapped) {
		t.Error("still recognised when wrapped in a layer")
	}
	if s := statusFailure(301, http.Header{}, nil); !s.permanent {
		t.Error("3xx redirects do not retry")
	}
}

// Retry succeeds after a rate limit: the channel does not count as failing, it just delivers after the wait.
func TestRateLimitedThenDelivered(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		c := calls
		mu.Unlock()
		if c == 1 {
			w.Header().Set("Retry-After", "9")
			w.WriteHeader(429)
			return
		}
		io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()
	attempts, waits, st := runDeliver(t, Target{Enabled: true, Name: "h", Type: "webhook", URL: srv.URL})
	if attempts != 2 || len(waits) != 1 || waits[0] != 9*time.Second {
		t.Fatalf("first rate-limited, second succeeds after 9 seconds: %d attempts, waits %v", attempts, waits)
	}
	if st.Down || st.Sent != 1 || st.Failed != 0 || st.LastError != "" {
		t.Errorf("a successful resend does not count as failing: %+v", st)
	}
}

// DingTalk and Feishu signing: a signature is included only when a secret is set.
func TestSignaturesOnlyWithSecret(t *testing.T) {
	var gotURL, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotURL, gotBody = r.URL.RawQuery, string(b)
		io.WriteString(w, `{"errcode":0,"code":0}`)
	}))
	defer srv.Close()
	a := rules.Alert{Rule: "r", Time: time.Now()}
	if err := send(Target{Type: "dingtalk", URL: srv.URL + "/send?access_token=t", Secret: "SEC-12345"}, "hi", a); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotURL, "timestamp=") || !strings.Contains(gotURL, "sign=") {
		t.Errorf("DingTalk signing: %s", gotURL)
	}
	if err := send(Target{Type: "dingtalk", URL: srv.URL + "/send?access_token=t"}, "hi", a); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(gotURL, "sign=") {
		t.Errorf("no secret configured, should carry no signature: %s", gotURL)
	}
	if err := send(Target{Type: "feishu", URL: srv.URL, Secret: "SEC-12345"}, "hi", a); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotBody, `"sign"`) || !strings.Contains(gotBody, `"timestamp"`) {
		t.Errorf("Feishu signing: %s", gotBody)
	}
	if err := send(Target{Type: "feishu", URL: srv.URL}, "hi", a); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(gotBody, `"sign"`) {
		t.Errorf("no secret configured, should carry no signature: %s", gotBody)
	}
}

// The generic Webhook receives plain text plus the full alert JSON, for integrating with your own systems.
func TestGenericWebhookPayload(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type: %s", ct)
		}
		json.NewDecoder(r.Body).Decode(&got)
	}))
	defer srv.Close()
	a := rules.Alert{Rule: "Port down", Key: "sw1", Count: 3, Window: "5m", Time: time.Now()}
	if err := send(Target{Type: "webhook", URL: srv.URL}, "text", a); err != nil {
		t.Fatal(err)
	}
	al, _ := got["alert"].(map[string]any)
	if got["text"] != "text" || al == nil || al["rule"] == nil && al["Rule"] == nil {
		t.Fatalf("payload: %v", got)
	}
	// Non-JSON 200 reply: the generic Webhook only looks at the status code, not the body
	if err := send(Target{Type: "webhook", URL: srv.URL}, "x", a); err != nil {
		t.Errorf("generic webhook 2xx is success: %v", err)
	}
}
