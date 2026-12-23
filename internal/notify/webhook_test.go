package notify

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/githubflyideas/logbell/internal/rules"
)

func captureWebhook(t *testing.T, params map[string]string) (string, http.Header, []byte) {
	t.Helper()
	var ct string
	var hdr http.Header
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ct, hdr = r.Header.Get("Content-Type"), r.Header.Clone()
		body, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	a := rules.Alert{Rule: "Port down", Key: "sw1", Severity: "critical", Count: 3, Window: "5m", Message: "Gi1/0/1 \"down\"\nsecond line"}
	tg := Target{Enabled: true, Name: "w", Type: "webhook", URL: srv.URL, Params: params}
	if err := Validate([]Target{tg}); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if err := send(tg, Text(a), a); err != nil {
		t.Fatalf("send: %v", err)
	}
	return ct, hdr, body
}

func TestWebhookPresetJSON(t *testing.T) {
	ct, _, body := captureWebhook(t, nil)
	if ct != "application/json" || !strings.Contains(string(body), `"text":`) || !strings.Contains(string(body), `"alert":`) {
		t.Fatalf("ct=%q body=%s", ct, body)
	}
}

func TestWebhookPresetMultipart(t *testing.T) {
	ct, _, body := captureWebhook(t, map[string]string{"body_type": "multipart"})
	if !strings.HasPrefix(ct, "multipart/form-data; boundary=") {
		t.Fatalf("ct=%q", ct)
	}
	for _, want := range []string{`name="msg"`, `name="alert"`, "Port down"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("body missing %q: %s", want, body)
		}
	}
}

func TestWebhookCustomBody(t *testing.T) {
	ct, hdr, body := captureWebhook(t, map[string]string{
		"body_type": "custom",
		"body":      `{"touser":"fengyongxiao","text":"{{msg}}","severity":"{{severity}}"}`,
		"headers":   "Authorization: Bearer abc\nX-Team: ops",
	})
	if ct != "application/json" || hdr.Get("Authorization") != "Bearer abc" || hdr.Get("X-Team") != "ops" {
		t.Fatalf("ct=%q hdr=%v", ct, hdr)
	}
	var m map[string]string
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("custom body not valid JSON after escaping: %v\n%s", err, body)
	}
	if m["touser"] != "fengyongxiao" || m["severity"] != "critical" || !strings.Contains(m["text"], "Port down") {
		t.Fatalf("body=%s", body)
	}
}

func TestWebhookHeadersJSONHint(t *testing.T) {
	// The exact mistake from the field: a JSON body pasted into headers.
	tg := Target{Name: "wer", Type: "webhook", URL: "https://example.com/hook",
		Params: map[string]string{"headers": "{\n\"touser\": \"fengyongxiao\",\n}"}}
	err := Validate([]Target{tg})
	if err == nil || !strings.Contains(err.Error(), "custom content") || !strings.Contains(err.Error(), "Name: value") {
		t.Fatalf("want hint error, got %v", err)
	}
	for _, bad := range []string{"no colon here", "Bad Name: v", ": v", "X-Ok: a\x01b"} {
		tg.Params["headers"] = bad
		if err := Validate([]Target{tg}); err == nil {
			t.Fatalf("headers %q should be rejected", bad)
		}
	}
}

func TestWebhookCustomNeedsBody(t *testing.T) {
	tg := Target{Name: "w", Type: "webhook", URL: "https://example.com/hook",
		Params: map[string]string{"body_type": "xml"}}
	if err := Validate([]Target{tg}); err == nil {
		t.Fatal("unknown body_type should be rejected")
	}
	for k, v := range map[string]string{"method": "DELETE", "content-type": "xml", "proxy": "ftp://x", "insecure": "maybe"} {
		tg.Params = map[string]string{k: v}
		if err := Validate([]Target{tg}); err == nil {
			t.Fatalf("%s=%s should be rejected", k, v)
		}
	}
}

func TestWebhookMethodAndSuccessMatch(t *testing.T) {
	var method string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer srv.Close()
	a := rules.Alert{Rule: "r", Key: "sw1", Severity: "warning"}
	tg := Target{Name: "w", Type: "webhook", URL: srv.URL,
		Params: map[string]string{"method": "PUT", "success-match": `"code":0`}}
	if err := send(tg, Text(a), a); err != nil || method != "PUT" {
		t.Fatalf("method=%s err=%v", method, err)
	}
	tg.Params["success-match"] = `"code":1`
	if err := send(tg, Text(a), a); err == nil || !strings.Contains(err.Error(), "the reply does not contain") {
		t.Fatalf("want success-match error, got %v", err)
	}
}

func TestWebhookFormAndTextContentType(t *testing.T) {
	ct, _, body := captureWebhook(t, map[string]string{
		"body_type": "custom", "content-type": "form", "body": "touser=ops&text={{.Text}}"})
	if ct != "application/x-www-form-urlencoded" || !strings.Contains(string(body), "touser=ops&text=") || strings.Contains(string(body), "\n") {
		t.Fatalf("ct=%q body=%s", ct, body)
	}
	ct, _, body = captureWebhook(t, map[string]string{
		"body_type": "custom", "content-type": "text", "body": "{{.StatusText}} {{.Name}}"})
	if !strings.HasPrefix(ct, "text/plain") || string(body) != "Alert Port down" {
		t.Fatalf("ct=%q body=%s", ct, body)
	}
}

func TestWebhookProxyAndInsecure(t *testing.T) {
	// A proxy that records the absolute-form request line.
	var proxied string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied = r.URL.String()
		_, _ = w.Write([]byte(`{}`))
	}))
	defer proxy.Close()
	a := rules.Alert{Rule: "r", Key: "sw1", Severity: "warning"}
	tg := Target{Name: "w", Type: "webhook", URL: "http://receiver.example/hook",
		Params: map[string]string{"proxy": proxy.URL}}
	if err := send(tg, Text(a), a); err != nil || proxied != "http://receiver.example/hook" {
		t.Fatalf("proxied=%q err=%v", proxied, err)
	}
	// Self-signed receiver: fails without insecure, passes with it.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	defer tlsSrv.Close()
	tg = Target{Name: "w", Type: "webhook", URL: tlsSrv.URL}
	if err := send(tg, Text(a), a); err == nil {
		t.Fatal("self-signed should fail without insecure")
	}
	tg.Params = map[string]string{"insecure": "yes"}
	if err := send(tg, Text(a), a); err != nil {
		t.Fatalf("insecure=yes: %v", err)
	}
	tg.Params = map[string]string{"ca-file": "/nonexistent/ca.pem"}
	if err := send(tg, Text(a), a); err == nil || !strings.Contains(err.Error(), "CA") {
		t.Fatalf("want CA error, got %v", err)
	}
}
