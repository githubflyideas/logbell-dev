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

// Every ready example must render to valid JSON with the alert text in
// it, exactly as the form offers it.
func TestWebhookExamplesRender(t *testing.T) {
	a := rules.Alert{Rule: "Port down", Key: "sw1", Severity: "critical", Count: 2, Window: "5m", Message: "Gi1/0/1 down"}
	if len(webhookExamples) != 8 {
		t.Fatalf("examples = %d, want 8 (Unagikuma's set)", len(webhookExamples))
	}
	seen := map[string]bool{}
	for _, ex := range webhookExamples {
		if ex.ID == "" || ex.Name == "" || ex.Body == "" {
			t.Fatalf("incomplete example %+v", ex)
		}
		if seen[ex.ID] {
			t.Fatalf("duplicate example %s", ex.ID)
		}
		seen[ex.ID] = true
		out := renderTemplate(ex.Body, Text(a), a, "json")
		var v any
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			t.Fatalf("example %s renders invalid JSON: %v\n%s", ex.ID, err, out)
		}
		if !strings.Contains(out, "Port down") {
			t.Fatalf("example %s lost the alert text: %s", ex.ID, out)
		}
		if strings.Contains(out, "{{") {
			t.Fatalf("example %s left a template name unrendered: %s", ex.ID, out)
		}
	}
}

// The field list is the Unagikuma custom webhook's, in order, plus the
// Uptime Kuma body preset selector.
func TestWebhookFieldListMatchesUnagikuma(t *testing.T) {
	var fields []Field
	for _, ti := range Types() {
		if ti.ID == "webhook" {
			fields = ti.Fields
		}
	}
	want := []string{"url", "method", "body_type", "content-type", "body",
		"success-match", "headers", "proxy", "ca-file", "insecure"}
	if len(fields) != len(want) {
		t.Fatalf("fields = %d, want %d: %+v", len(fields), len(want), fields)
	}
	for i, k := range want {
		if fields[i].Key != k {
			t.Fatalf("field %d = %q, want %q", i, fields[i].Key, k)
		}
		if fields[i].Label == "" {
			t.Fatalf("field %q has no label", k)
		}
	}
	byKey := map[string]Field{}
	for _, f := range fields {
		byKey[f.Key] = f
	}
	if got := strings.Join(byKey["method"].Options, ","); got != "POST,PUT,GET" {
		t.Fatalf("method options = %s", got)
	}
	if got := strings.Join(byKey["content-type"].Options, ","); got != "json,form,text" {
		t.Fatalf("content-type options = %s", got)
	}
	if got := strings.Join(byKey["body_type"].OptionNames, ","); got != "Preset - application/json,Preset - multipart/form-data,Custom content" {
		t.Fatalf("body presets = %s", got)
	}
	if len(byKey["body"].Examples) != len(webhookExamples) {
		t.Fatal("body field must offer the examples")
	}
	for _, k := range []string{"url", "headers", "proxy"} {
		if !IsSecretParam("webhook", k) {
			t.Fatalf("%s must be stored as a secret", k)
		}
	}
	for _, k := range []string{"method", "body", "success-match", "ca-file", "insecure"} {
		if IsSecretParam("webhook", k) {
			t.Fatalf("%s must not be a secret", k)
		}
	}
}

func TestWebhookValidationMatrix(t *testing.T) {
	base := func() Target {
		return Target{Name: "w", Type: "webhook", URL: "https://example.com/hook", Params: map[string]string{}}
	}
	ok := []map[string]string{
		{},
		{"method": "GET"},
		{"method": "put"},
		{"body_type": "multipart"},
		{"body_type": "custom", "content-type": "form", "body": "a={{.Text}}"},
		{"body_type": "custom"},
		{"proxy": "env"},
		{"proxy": "socks5://127.0.0.1:1080"},
		{"proxy": "http://user:pass@proxy.example.com:3128"},
		{"insecure": "yes"},
		{"insecure": "no"},
		{"ca-file": "/etc/ssl/company-ca.pem"},
		{"success-match": `"code":0`},
		{"headers": "Authorization: Bearer abc\nX-Team: ops"},
		{"headers": ""},
	}
	for i, p := range ok {
		tg := base()
		tg.Params = p
		if err := Validate([]Target{tg}); err != nil {
			t.Fatalf("ok case %d %v: %v", i, p, err)
		}
	}
	bad := []struct {
		params map[string]string
		hint   string
	}{
		{map[string]string{"method": "DELETE"}, "HTTP method"},
		{map[string]string{"method": "PATCH"}, "HTTP method"},
		{map[string]string{"body_type": "xml"}, "request body"},
		{map[string]string{"content-type": "xml"}, "content type"},
		{map[string]string{"proxy": "ftp://x"}, "proxy"},
		{map[string]string{"proxy": "proxy.example.com"}, "proxy"},
		{map[string]string{"insecure": "maybe"}, "skip certificate verification"},
		{map[string]string{"headers": `{"touser":"ops"}`}, "body template"},
		{map[string]string{"headers": "[1,2]"}, "body template"},
		{map[string]string{"headers": "no colon"}, "Name: value"},
		{map[string]string{"headers": "Bad Name: v"}, "Name: value"},
		{map[string]string{"body": strings.Repeat("x", 8001)}, "too long"},
	}
	for i, c := range bad {
		tg := base()
		tg.Params = c.params
		err := Validate([]Target{tg})
		if err == nil || !strings.Contains(err.Error(), c.hint) {
			t.Fatalf("bad case %d %v: err=%v, want hint %q", i, c.params, err, c.hint)
		}
	}
}

func TestWebhookTemplateVariables(t *testing.T) {
	a := rules.Alert{Rule: "Port down", Key: "sw1", Severity: "critical", Message: "Gi1/0/1 down"}
	cases := []struct{ tmpl, ct, want string }{
		{"{{.Name}}", "text", "Port down"},
		{"{{.Target}}", "text", "sw1"},
		{"{{.Kind}}", "text", "PROBLEM"},
		{"{{.StatusText}}", "text", "Alert"},
		{"{{.Severity}}", "text", "critical"},
		{"{{.Detail}}", "text", "Gi1/0/1 down"},
		{"{{msg}}", "text", Text(a)},
		{"{{ msg }}", "text", Text(a)},
		{"{{title}}", "text", "LogBell alert: Port down"},
		{"{{rule}}/{{key}}", "text", "Port down/sw1"},
		{"{{unknown}}", "text", "{{unknown}}"},
	}
	for _, c := range cases {
		if got := renderTemplate(c.tmpl, Text(a), a, c.ct); got != c.want {
			t.Fatalf("%q = %q, want %q", c.tmpl, got, c.want)
		}
	}
	r := a
	r.Recovered = true
	if got := renderTemplate("{{.Kind}} {{.StatusText}}", Text(r), r, "text"); got != "RECOVERY Recovered" {
		t.Fatalf("recovery = %q", got)
	}
	// JSON escaping: quotes, backslashes and newlines cannot break out.
	q := rules.Alert{Rule: `a"b\c`, Key: "k", Severity: "warning", Message: "line1\nline2"}
	out := renderTemplate(`{"text":"{{.Text}}"}`, Text(q), q, "json")
	var m map[string]string
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("escaped body invalid: %v\n%s", err, out)
	}
	// Form escaping: & and = stay inside one field.
	out = renderTemplate("text={{.Text}}", "a&b=c d", a, "form")
	if out != "text=a%26b%3Dc+d" {
		t.Fatalf("form escape = %q", out)
	}
	// {{alert}} is raw JSON.
	out = renderTemplate(`{"alert":{{alert}}}`, Text(a), a, "json")
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		// m is map[string]string; alert is an object, so decode loosely.
		var loose map[string]any
		if err2 := json.Unmarshal([]byte(out), &loose); err2 != nil {
			t.Fatalf("alert body invalid: %v\n%s", err2, out)
		}
	}
}

func TestWebhookGetAndURLTemplate(t *testing.T) {
	var method, uri string
	var bodyLen int
	srv := captureServer(t, &method, &uri, &bodyLen)
	a := rules.Alert{Rule: "Port down", Key: "sw1", Severity: "warning"}
	tg := Target{Name: "w", Type: "webhook", URL: srv + "/hook?rule={{.Name}}&key={{.Target}}",
		Params: map[string]string{"method": "GET"}}
	if err := send(tg, Text(a), a); err != nil {
		t.Fatal(err)
	}
	if method != "GET" || bodyLen != 0 {
		t.Fatalf("method=%s bodyLen=%d", method, bodyLen)
	}
	if !strings.Contains(uri, "key=sw1") || strings.Contains(uri, "{{") {
		t.Fatalf("uri=%s", uri)
	}
}

func TestWebhookCustomEmptyBodyIsPresetJSON(t *testing.T) {
	ct, _, body := captureWebhook(t, map[string]string{"body_type": "custom", "content-type": "text"})
	if ct != "application/json" || !strings.Contains(string(body), `"alert":`) {
		t.Fatalf("ct=%q body=%s", ct, body)
	}
}

func TestParseHeaders(t *testing.T) {
	h, err := parseHeaders("Authorization: Bearer abc\n\nX-Team: ops\nX-Empty:\n")
	if err != nil {
		t.Fatal(err)
	}
	if h.Get("Authorization") != "Bearer abc" || h.Get("X-Team") != "ops" {
		t.Fatalf("headers=%v", h)
	}
	if _, ok := h["X-Empty"]; !ok {
		t.Fatal("empty-value header dropped")
	}
	// A later line wins, as http.Header.Set does in Unagikuma.
	h, err = parseHeaders("X-A: 1\nX-A: 2")
	if err != nil || h.Get("X-A") != "2" {
		t.Fatalf("h=%v err=%v", h, err)
	}
	for _, bad := range []string{
		`{"a":1}`, `[1]`, "no colon", "Bad Name: v", ": v", "X: a\x01b", "中文: v",
	} {
		if _, err := parseHeaders(bad); err == nil {
			t.Fatalf("headers %q should be rejected", bad)
		}
	}
	if h, err := parseHeaders("  \n\n"); err != nil || len(h) != 0 {
		t.Fatalf("blank headers: h=%v err=%v", h, err)
	}
}

func captureServer(t *testing.T, method, uri *string, bodyLen *int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*method, *uri = r.Method, r.URL.RequestURI()
		b, _ := io.ReadAll(r.Body)
		*bodyLen = len(b)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// The catalogue the page renders from must carry the examples and the
// preset names, or the dialog would show bare values.
func TestWebhookCatalogueShape(t *testing.T) {
	for _, ti := range Types() {
		if ti.ID != "webhook" {
			continue
		}
		for _, f := range ti.Fields {
			if f.Key == "body" && len(f.Examples) == 0 {
				t.Fatal("body examples missing from catalogue")
			}
			if f.Key == "body_type" && len(f.OptionNames) != len(f.Options) {
				t.Fatal("body_type option names missing from catalogue")
			}
		}
		return
	}
	t.Fatal("webhook type missing from catalogue")
}

func TestWebhookInsecureParsing(t *testing.T) {
	for _, v := range []string{"yes", "YES", "true", "on", "1", " yes "} {
		if !yes(v) {
			t.Fatalf("yes(%q) = false", v)
		}
	}
	for _, v := range []string{"", "no", "false", "off", "0", "maybe"} {
		if yes(v) {
			t.Fatalf("yes(%q) = true", v)
		}
	}
}
