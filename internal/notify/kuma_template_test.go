package notify

import (
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

// The exact template fyx pasted from Uptime Kuma must render with real
// values in both branches, not be sent verbatim.
func TestKumaTemplateRenders(t *testing.T) {
	tmpl := "{% if heartbeatJSON.status == 1 %}🟢 service recovered-From-jp02-logbell{% else %}🔴 service alert-From-jp02-logbell{% endif %}\n" +
		"monitor:{{ monitorJSON.name }}\ntype:{{ monitorJSON.type }}\naddress:{{ monitorJSON.hostname }}\n" +
		"status:{% if heartbeatJSON.status == 1 %}UP ✅{% else %}DOWN ❌{% endif %}\n" +
		"message:{{ heartbeatJSON.msg }}\ntime:   {{ heartbeatJSON.localDateTime }}"
	at := time.Date(2026, 12, 22, 13, 0, 0, 0, time.Local)
	down := rules.Alert{Time: at, Rule: "Port down", Key: "jp02", Host: "jp02", Addr: "10.0.0.2", Source: "syslog", Message: "Gi0/1 down $1"}
	got := renderTemplate(tmpl, "text", down, "text")
	for _, want := range []string{"🔴 service alert", "monitor:Port down", "type:syslog", "address:jp02", "status:DOWN ❌", "message:Gi0/1 down $1", "time:   2026-12-22 13:00:00"} {
		if !strings.Contains(got, want) {
			t.Errorf("down render missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "{%") || strings.Contains(got, "{{") {
		t.Errorf("template syntax leaked into output:\n%s", got)
	}
	up := down
	up.Recovered = true
	got = renderTemplate(tmpl, "text", up, "text")
	for _, want := range []string{"🟢 service recovered", "status:UP ✅"} {
		if !strings.Contains(got, want) {
			t.Errorf("up render missing %q:\n%s", want, got)
		}
	}
	// no-space variables, nested if, != and bare truthiness
	got = renderTemplate("{{monitorJSON.name}}/{{heartbeatJSON.status}}{% if heartbeatJSON.status != 1 %}!{% if msg %}M{% endif %}{% endif %}", "hello", down, "text")
	if got != "Port down/0!M" {
		t.Errorf("nested/no-space render: %q", got)
	}
	// malformed template is rejected at validation, not sent verbatim
	if err := validateKumaTemplate("{% if heartbeatJSON.status == 1 %}x"); err == nil {
		t.Error("unpaired if must fail validation")
	}
	if err := validateWebhook(Target{Name: "w", Params: map[string]string{"body": "{% if x %}y"}}); err == nil {
		t.Error("webhook validation must reject unpaired if")
	}
}

func TestKumaCondForms(t *testing.T) {
	vars := map[string]string{"heartbeatJSON.status": "1", "monitorJSON.name": "sw1", "msg": "hi"}
	for cond, want := range map[string]bool{
		"heartbeatJSON.status == 1":   true,
		"heartbeatJSON.status == 0":   false,
		"heartbeatJSON.status != 0":   true,
		"heartbeatJSON.status >= 1":   true,
		"heartbeatJSON.status < 1":    false,
		"heartbeatJSON.status":        true,
		"not heartbeatJSON.status":    false,
		"monitorJSON.name == 'sw1'":   true,
		`monitorJSON.name == "other"`: false,
		"missing.var":                 false,
		"msg":                         true,
	} {
		if got := evalKumaCond(cond, vars); got != want {
			t.Errorf("cond %q = %v, want %v", cond, got, want)
		}
	}
	if got := renderKumaIf("a{% else %}b", vars); got != "a" {
		t.Errorf("unmatched else renders head only: %q", got)
	}
	if err := validateKumaTemplate("{% if x %}a{% else %}b{% endif %}"); err != nil {
		t.Errorf("paired if/else must validate: %v", err)
	}
	if err := validateKumaTemplate("plain {{msg}}"); err != nil {
		t.Errorf("no kuma tags must validate: %v", err)
	}
}

// End to end through webhookBody: a custom JSON body carrying the Kuma
// template renders, and JSON escaping keeps quotes in the detail safe.
func TestKumaTemplateInWebhookBody(t *testing.T) {
	target := Target{Name: "sms", Type: "webhook", URL: "https://example.com/hook", Params: map[string]string{
		"body_type":    "custom",
		"content-type": "json",
		"body":         `{"content":"{% if heartbeatJSON.status == 1 %}UP{% else %}DOWN{% endif %} {{ monitorJSON.name }}@{{ monitorJSON.hostname }}: {{ heartbeatJSON.msg }}"}`,
	}}
	a := rules.Alert{Time: time.Date(2026, 12, 22, 13, 0, 0, 0, time.Local),
		Rule: "Port down", Key: "jp02", Host: "jp02", Source: "syslog",
		Message: `Gi0/1 "down"`, Severity: "warning"}
	body, ct, err := webhookBody(target, "text", a)
	if err != nil || ct != "application/json" {
		t.Fatalf("webhookBody: %v %s", err, ct)
	}
	want := `{"content":"DOWN Port down@jp02: Gi0/1 \"down\""}`
	if string(body) != want {
		t.Fatalf("rendered body:\n got %s\nwant %s", body, want)
	}
	a.Recovered = true
	body, _, err = webhookBody(target, "text", a)
	if err != nil || !strings.Contains(string(body), `"UP `) {
		t.Fatalf("recovery branch: %v %s", err, body)
	}
	// form bodies escape the substituted values
	target.Params["content-type"] = "form"
	target.Params["body"] = "msg={{ heartbeatJSON.msg }}&name={{ monitorJSON.name }}"
	a.Recovered = false
	body, ct, err = webhookBody(target, "text", a)
	if err != nil || ct != "application/x-www-form-urlencoded" {
		t.Fatalf("form webhookBody: %v %s", err, ct)
	}
	if strings.Contains(string(body), `"down"`) || !strings.Contains(string(body), "msg=Gi0%2F1") {
		t.Fatalf("form escaping: %s", body)
	}
	// URL templates render too (GET hooks)
	target.Params = map[string]string{"method": "GET"}
	target.URL = "https://example.com/hook?name={{ monitorJSON.name }}&status={{ heartbeatJSON.status }}"
	req, err := webhookRequest(target, "text", a)
	if err != nil {
		t.Fatal(err)
	}
	if got := req.URL.String(); !strings.Contains(got, "status=0") || strings.Contains(got, "{{") {
		t.Fatalf("URL template render: %s", got)
	}
}

func TestKumaTruthy(t *testing.T) {
	for v, want := range map[string]bool{
		"": false, "0": false, "false": false, "no": false,
		"1": true, "true": true, "down": true, " yes ": true,
	} {
		if got := kumaTruthy(v); got != want {
			t.Errorf("kumaTruthy(%q) = %v, want %v", v, got, want)
		}
	}
}
