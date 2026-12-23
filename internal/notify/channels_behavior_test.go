package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/githubflyideas/logbell/internal/rules"
)

func jsonOf(t *testing.T, g *seen) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(g.Body), &m); err != nil {
		t.Fatalf("request body is not JSON: %v: %s", err, g.Body)
	}
	return m
}

func sendAs(t *testing.T, typ string, p map[string]string, a rules.Alert) (*seen, error) {
	t.Helper()
	g := capture(t, 200, replyFor(typ))
	return g, send(Target{Type: typ, Name: typ, Params: p}, Text(a), a)
}

// For channels whose service carries a result code inside 200, tests give it a "success" reply.
func replyFor(typ string) string {
	for _, c := range chCases {
		if c.typ == typ {
			return replyOf(c)
		}
	}
	return `{}`
}

func paramsOf(typ string) map[string]string {
	for _, c := range chCases {
		if c.typ == typ {
			return c.params
		}
	}
	return nil
}

func withSeverity(sev string) rules.Alert { a := testAlert; a.Severity = sev; return a }

func recovered() rules.Alert { a := testAlert; a.Recovered = true; return a }

// Severity is converted into each service's own terms.
func TestSeverityMapping(t *testing.T) {
	cases := []struct{ typ, sev, field, want string }{
		{"pagerduty", "critical", "payload.severity", "critical"},
		{"pagerduty", "warning", "payload.severity", "warning"},
		{"pagerduty", "info", "payload.severity", "info"},
		{"pagerduty", "weird", "payload.severity", "warning"},
		{"opsgenie", "critical", "priority", "P1"},
		{"opsgenie", "warning", "priority", "P3"},
		{"opsgenie", "info", "priority", "P5"},
		{"alerta", "critical", "severity", "critical"},
		{"alerta", "warning", "severity", "warning"},
		{"alerta", "info", "severity", "informational"},
		{"flashduty", "critical", "event_status", "Critical"},
		{"flashduty", "warning", "event_status", "Warning"},
		{"flashduty", "info", "event_status", "Info"},
		{"pagertree", "critical", "Urgency", "high"},
		{"pagertree", "warning", "Urgency", "medium"},
		{"pagertree", "info", "Urgency", "low"},
		{"splunkoncall", "critical", "message_type", "CRITICAL"},
		{"splunkoncall", "warning", "message_type", "WARNING"},
		{"splunkoncall", "info", "message_type", "INFO"},
		{"ntfy", "critical", "priority", "5"},
		{"ntfy", "warning", "priority", "4"},
		{"ntfy", "info", "priority", "3"},
		{"bark", "critical", "level", "timeSensitive"},
		{"bark", "warning", "level", "active"},
		{"techulus", "critical", "timeSensitive", "true"},
		{"techulus", "warning", "timeSensitive", "false"},
	}
	for _, c := range cases {
		g, err := sendAs(t, c.typ, paramsOf(c.typ), withSeverity(c.sev))
		if err != nil {
			t.Errorf("%s/%s: %v", c.typ, c.sev, err)
			continue
		}
		var v any = jsonOf(t, g)
		for _, k := range strings.Split(c.field, ".") {
			v, _ = v.(map[string]any)[k]
		}
		if s, _ := json.Marshal(v); strings.Trim(string(s), `"`) != c.want {
			t.Errorf("%s/%s: %s = %s, want %s", c.typ, c.sev, c.field, s, c.want)
		}
	}
}

// Colour channels: Pumble changes colour by severity.
func TestPumbleColors(t *testing.T) {
	for sev, want := range map[string]string{"critical": "#DC3645", "warning": "#F0A030", "info": "#5BDD8B"} {
		g, err := sendAs(t, "pumble", paramsOf("pumble"), withSeverity(sev))
		if err != nil || !strings.Contains(g.Body, want) {
			t.Errorf("%s should be %s: %v %s", sev, want, err, g.Body)
		}
	}
}

// Recovery messages: each incident platform has its own "resolve" mechanism, and the title says recovery.
func TestRecoveredTitles(t *testing.T) {
	for _, c := range chCases {
		g, err := sendAs(t, c.typ, c.params, recovered())
		if err != nil {
			t.Errorf("%s failed to send the recovery message: %v", c.typ, err)
			continue
		}
		switch c.typ {
		case "46elks", "twilio", "clicksend", "pushover":
			continue // SMS and Pushover have separate assertions
		case "pagerduty", "opsgenie", "goalert", "squadcast", "pagertree", "signl4", "grafanaoncall", "splunkoncall", "alerta", "flashduty":
			continue // checked specifically by TestIncidentChannelsResolveWithTheSameKey
		}
		if !strings.Contains(g.Body+g.URL, "recover") && c.typ != "yzj" && c.typ != "nextcloudtalk" && c.typ != "zulip" && c.typ != "chatwork" {
			t.Errorf("%s recovery message does not say recovery: %s", c.typ, truncRunes(g.Body, 200))
		}
	}
}

// Opsgenie recovery uses the "close" endpoint, with the alias in the address and no priority or description.
func TestOpsgenieCloseUsesAlias(t *testing.T) {
	g, err := sendAs(t, "opsgenie", paramsOf("opsgenie"), recovered())
	if err != nil {
		t.Fatal(err)
	}
	key := message("", testAlert).DedupKey
	if !strings.Contains(g.URL, "/v2/alerts/"+key+"/close?identifierType=alias") {
		t.Errorf("close address: %s", g.URL)
	}
	if strings.Contains(g.Body, "priority") || !strings.Contains(g.Body, `"source":"LogBell"`) {
		t.Errorf("close request body: %s", g.Body)
	}
	p := map[string]string{"api_key": "k"}
	g, _ = sendAs(t, "opsgenie", p, testAlert)
	if !strings.HasPrefix(g.URL, "https://api.opsgenie.com/v2/alerts") {
		t.Errorf("default region is the US site: %s", g.URL)
	}
}

// Channels with options: unset uses the default, set uses the given value.
func TestOptionalFieldsAndDefaults(t *testing.T) {
	g, _ := sendAs(t, "discord", P("webhook_url", "https://discord.com/api/webhooks/1/a"), testAlert)
	if jsonOf(t, g)["username"] != "LogBell" {
		t.Errorf("Discord default display name: %s", g.Body)
	}
	g, _ = sendAs(t, "discord", P("webhook_url", "https://discord.com/api/webhooks/1/a", "username", "room"), testAlert)
	if jsonOf(t, g)["username"] != "room" {
		t.Errorf("Discord custom display name: %s", g.Body)
	}
	g, _ = sendAs(t, "mattermost", P("webhook_url", "https://mm/h/a"), testAlert)
	if _, has := jsonOf(t, g)["channel"]; has {
		t.Errorf("Mattermost with no channel set should not carry channel: %s", g.Body)
	}
	g, _ = sendAs(t, "rocketchat", P("webhook_url", "https://rc/h/a"), testAlert)
	if _, has := jsonOf(t, g)["channel"]; has {
		t.Errorf("Rocket.Chat with no channel set should not carry channel: %s", g.Body)
	}
	g, _ = sendAs(t, "telegram", P("bot_token", "1:A", "chat_id", "5"), testAlert)
	m := jsonOf(t, g)
	if _, has := m["message_thread_id"]; has || m["disable_notification"] != false {
		t.Errorf("Telegram default ring, no topic: %s", g.Body)
	}
	if !strings.HasPrefix(g.URL, "https://api.telegram.org/bot1:A/sendMessage") {
		t.Errorf("Telegram default server: %s", g.URL)
	}
	g, _ = sendAs(t, "telegram", P("bot_token", "1:A", "chat_id", "5", "server", "https://tg.example.com/"), testAlert)
	if !strings.HasPrefix(g.URL, "https://tg.example.com/bot1:A/sendMessage") {
		t.Errorf("Telegram self-hosted server: %s", g.URL)
	}
	g, _ = sendAs(t, "pushover", P("app_token", "a", "user_key", "u", "device", "phone1"), testAlert)
	v, _ := url.ParseQuery(g.Body)
	if v.Get("device") != "phone1" || v.Get("priority") != "1" {
		t.Errorf("Pushover device and priority: %s", g.Body)
	}
	g, _ = sendAs(t, "bark", P("device_key", "k", "server", "https://bark.example.com", "group", "room"), testAlert)
	if !strings.HasPrefix(g.URL, "https://bark.example.com/push") || jsonOf(t, g)["group"] != "room" {
		t.Errorf("Bark self-hosted: %s %s", g.URL, g.Body)
	}
	g, _ = sendAs(t, "pushdeer", P("key", "k", "server", "https://pd.example.com/"), testAlert)
	if !strings.HasPrefix(g.URL, "https://pd.example.com/message/push") {
		t.Errorf("PushDeer self-hosted: %s", g.URL)
	}
	g, _ = sendAs(t, "wpush", P("api_key", "k", "channel", "sms"), testAlert)
	if jsonOf(t, g)["channel"] != "sms" {
		t.Errorf("WPush channel: %s", g.Body)
	}
	g, _ = sendAs(t, "homeassistant", P("url", "http://ha", "token", "t", "service", "mobile_app_pixel"), testAlert)
	if !strings.HasSuffix(g.URL, "/api/services/notify/mobile_app_pixel") {
		t.Errorf("Home Assistant service name: %s", g.URL)
	}
	g, _ = sendAs(t, "alerta", P("endpoint", "https://a/api/alert", "api_key", "k", "environment", "Lab"), testAlert)
	if jsonOf(t, g)["environment"] != "Lab" {
		t.Errorf("Alerta environment: %s", g.Body)
	}
	g, _ = sendAs(t, "lunasea", P("id", "u1"), testAlert)
	if !strings.HasSuffix(g.URL, "/custom/user/u1") {
		t.Errorf("LunaSea defaults to sending to a user: %s", g.URL)
	}
}

// Gotify priority accepts only 0-10; anything else falls back to the default 8.
func TestGotifyPriority(t *testing.T) {
	for in, want := range map[string]string{"": "8", "0": "0", "10": "10", "11": "8", "abc": "8", "-1": "8", "3": "3"} {
		g, _ := sendAs(t, "gotify", P("server", "https://g", "token", "t", "priority", in), testAlert)
		if got := jsonOf(t, g)["priority"]; got != float64(atoi(want)) {
			t.Errorf("priority %q -> %v, want %s", in, got, want)
		}
	}
}

// ntfy: a token takes precedence over username/password; neither set means no auth header.
func TestNtfyAuth(t *testing.T) {
	g, _ := sendAs(t, "ntfy", P("topic", "t"), testAlert)
	if g.Header.Get("Authorization") != "" {
		t.Errorf("anonymous sending should carry no auth: %v", g.Header)
	}
	g, _ = sendAs(t, "ntfy", P("topic", "t", "username", "u", "password", "p"), testAlert)
	if h := g.Header.Get("Authorization"); !strings.HasPrefix(h, "Basic ") {
		t.Errorf("username/password: %q", h)
	}
	g, _ = sendAs(t, "ntfy", P("topic", "t", "username", "u", "password", "p", "token", "tk"), testAlert)
	if g.Header.Get("Authorization") != "Bearer tk" {
		t.Errorf("token takes precedence: %q", g.Header.Get("Authorization"))
	}
	g, _ = sendAs(t, "ntfy", P("topic", "t"), recovered())
	if !strings.Contains(g.Body, "white_check_mark") {
		t.Errorf("recovery uses a checkmark tag: %s", g.Body)
	}
	g, _ = sendAs(t, "ntfy", P("topic", "t", "server", "https://ntfy.example.com/"), testAlert)
	if g.URL != "https://ntfy.example.com" {
		t.Errorf("self-hosted address drops the trailing slash: %s", g.URL)
	}
}

// Multiple recipients: comma-separated, whitespace and empty items ignored.
func TestRecipientsAreSplit(t *testing.T) {
	g, _ := sendAs(t, "resend", P("api_key", "k", "from", "a@x.com", "to", " a@x.com ,, b@x.com,"), testAlert)
	var to []string
	for _, v := range jsonOf(t, g)["to"].([]any) {
		to = append(to, v.(string))
	}
	if strings.Join(to, "|") != "a@x.com|b@x.com" {
		t.Errorf("recipients: %v", to)
	}
	g, _ = sendAs(t, "sendgrid", P("api_key", "k", "from", "a@x.com", "to", "a@x.com;b@x.com"), testAlert)
	if !strings.Contains(g.Body, `{"email":"a@x.com"},{"email":"b@x.com"}`) {
		t.Errorf("semicolons are separators too: %s", g.Body)
	}
	if got := listOf(" , ,"); len(got) != 0 {
		t.Errorf("all empty items: %v", got)
	}
}

// Email API HTML bodies are escaped, with newlines becoming <br>.
func TestBrevoEscapesHTML(t *testing.T) {
	a := testAlert
	a.Message = "<script>alert(1)</script> & more"
	g := capture(t, 200, `{}`)
	if err := send(Target{Type: "brevo", Params: paramsOf("brevo")}, "a<b>\nc&d", a); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(g.Body, "<b>") || !strings.Contains(g.Body, "a\\u0026lt;b\\u0026gt;\\u003cbr\\u003ec\\u0026amp;d") && !strings.Contains(g.Body, "&lt;b&gt;") {
		t.Errorf("body should be escaped: %s", g.Body)
	}
	if htmlEscape(`<a href="x">&</a>`) != `&lt;a href="x"&gt;&amp;&lt;/a&gt;` {
		t.Error("htmlEscape")
	}
}

// ClickSend does not accept Chinese: send only the ASCII part rather than dropping the whole message.
func TestClickSendASCII(t *testing.T) {
	if asciiOnly("\u7aef\u53e3 down \u5728 core-sw1") != " down  core-sw1" {
		t.Errorf("asciiOnly: %q", asciiOnly("\u7aef\u53e3 down \u5728 core-sw1"))
	}
	local := testAlert
	local.Rule = "\u7aef\u53e3 down"
	g, _ := sendAs(t, "clicksend", paramsOf("clicksend"), local)
	if strings.Contains(g.Body, "\u7aef") || !strings.Contains(g.Body, "core-sw1") {
		t.Errorf("SMS body: %s", g.Body)
	}
}

// Number parsing: only plain numbers from 0-1000 are accepted.
func TestAtoi(t *testing.T) {
	for in, want := range map[string]int{"0": 0, "7": 7, "10": 10, "1000": 1000, "1001": -1, "": -1, "x": -1, "1x": -1, " 1": -1, "-3": -1, "99999999999": -1} {
		if got := atoi(in); got != want {
			t.Errorf("atoi(%q) = %d, want %d", in, got, want)
		}
	}
}

// Nextcloud Talk: the signature is HMAC-SHA256(random string + message), which the server uses to confirm it is one of its own.
func TestNextcloudTalkSignature(t *testing.T) {
	g, err := sendAs(t, "nextcloudtalk", paramsOf("nextcloudtalk"), testAlert)
	if err != nil {
		t.Fatal(err)
	}
	random, sig := g.Header.Get("X-Nextcloud-Talk-Bot-Random"), g.Header.Get("X-Nextcloud-Talk-Bot-Signature")
	if len(random) != 64 || len(sig) != 64 {
		t.Fatalf("random string is %d characters, signature %d", len(random), len(sig))
	}
	text := jsonOf(t, g)["message"].(string)
	if sig != hmacHex("SEC", random+text) {
		t.Error("signature does not match")
	}
	g2, _ := sendAs(t, "nextcloudtalk", paramsOf("nextcloudtalk"), testAlert)
	if g2.Header.Get("X-Nextcloud-Talk-Bot-Random") == random {
		t.Error("each message should have a different random string")
	}
	g, _ = sendAs(t, "nextcloudtalk", paramsOf("nextcloudtalk"), recovered())
	if jsonOf(t, g)["silent"] != true {
		t.Error("recovery messages are sent silently")
	}
}

// Matrix: one transaction ID per message, so retrying the same message does not duplicate it in the room and a different message cannot collide.
func TestMatrixTxnIDs(t *testing.T) {
	g1, _ := sendAs(t, "matrix", paramsOf("matrix"), testAlert)
	g2, _ := sendAs(t, "matrix", paramsOf("matrix"), testAlert)
	last := func(u string) string { return u[strings.LastIndex(u, "/")+1:] }
	if len(last(g1.URL)) != 24 || last(g1.URL) == last(g2.URL) {
		t.Errorf("transaction IDs: %s %s", g1.URL, g2.URL)
	}
}

// Text in the Teams Adaptive Card must display with line breaks.
func TestTeamsWrapsText(t *testing.T) {
	g, _ := sendAs(t, "teams", paramsOf("teams"), testAlert)
	if !strings.Contains(g.Body, `"wrap":true`) || !strings.Contains(g.Body, `"version":"1.4"`) {
		t.Errorf("card: %s", g.Body)
	}
}

// ServerChan 3 and the old version use different addresses; other keys use the old version.
func TestServerChanVersions(t *testing.T) {
	g, _ := sendAs(t, "serverchan", P("send_key", "SCT555abc"), testAlert)
	if !strings.HasPrefix(g.URL, "https://sctapi.ftqq.com/SCT555abc.send") {
		t.Errorf("old version: %s", g.URL)
	}
	g, _ = sendAs(t, "serverchan", P("send_key", "sctp77tK"), testAlert)
	if !strings.HasPrefix(g.URL, "https://77.push.ft07.com/send/sctp77tK.send") {
		t.Errorf("ServerChan 3: %s", g.URL)
	}
	g, _ = sendAs(t, "serverchan", P("send_key", "sctpXtK"), testAlert)
	if !strings.HasPrefix(g.URL, "https://sctapi.ftqq.com/") {
		t.Errorf("a non-numeric ID uses the old version: %s", g.URL)
	}
}

// When the Yunzhijia address already has parameters, append with &.
func TestYZJQuerySeparator(t *testing.T) {
	g, _ := sendAs(t, "yzj", P("webhook_url", "https://y.com/send?a=1", "token", "t t"), testAlert)
	if !strings.Contains(g.URL, "send?a=1&yzjtype=0&yzjtoken=t+t") {
		t.Errorf("address: %s", g.URL)
	}
}

// The service replies "not successful" (wrong code inside HTTP 200): error with the service's own explanation, without carrying the token into the error.
func TestServiceLevelFailuresAreReported(t *testing.T) {
	cases := []struct{ typ, reply, want string }{
		{"telegram", `{"ok":false,"description":"Forbidden: bot was blocked"}`, "bot was blocked"},
		{"bark", `{"code":400,"message":"device key not found"}`, "device key not found"},
		{"pushover", `{"status":0,"errors":["user identifier is not a valid user"]}`, "status=0"},
		{"clicksend", `{"response_code":"INVALID_RECIPIENT","response_msg":"bad number"}`, "INVALID_RECIPIENT"},
		{"pushplus", `{"code":900,"msg":"user account is not activated"}`, "not activated"},
		{"serverchan", `{"code":40001,"message":"bad key"}`, "code=40001"},
		{"wpush", `{"code":1,"msg":"no"}`, "code=1"},
		{"wxpusher", `{"code":1001,"msg":"spt invalid"}`, "code=1001"},
		{"yzj", `{"success":false,"error":"token wrong"}`, "success=false"},
	}
	for _, c := range cases {
		capture(t, 200, c.reply)
		err := send(Target{Type: c.typ, Params: paramsOf(c.typ)}, "x", testAlert)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: reply %s -> %v, should contain %q", c.typ, c.reply, err, c.want)
			continue
		}
		for _, v := range paramsOf(c.typ) {
			if len(v) > 4 && secretish(c.typ, v) && strings.Contains(err.Error(), v) {
				t.Errorf("%s: error should not contain credential %q", c.typ, v)
			}
		}
	}
}

func secretish(typ, v string) bool {
	for k, pv := range paramsOf(typ) {
		if pv == v && IsSecretParam(typ, k) {
			return true
		}
	}
	return false
}

// All channels: HTTP 401 is a permanent failure (wrong credentials, retrying is useless), 500 retries; the error states the status code.
func TestEveryChannelClassifiesHTTPFailures(t *testing.T) {
	for _, c := range chCases {
		capture(t, 401, `{"error":"bad credentials"}`)
		err := send(Target{Type: c.typ, Params: c.params}, "x", testAlert)
		if err == nil || !isPermanent(err) || !strings.Contains(err.Error(), "401") {
			t.Errorf("%s: 401 should be a permanent failure stating the status code: %v", c.typ, err)
		}
		capture(t, 503, `oops`)
		err = send(Target{Type: c.typ, Params: c.params}, "x", testAlert)
		if err == nil || isPermanent(err) || !strings.Contains(err.Error(), "503") {
			t.Errorf("%s: 503 should be retryable: %v", c.typ, err)
		}
		capture(t, 302, ``)
		if err = send(Target{Type: c.typ, Params: c.params}, "x", testAlert); err == nil || !isPermanent(err) {
			t.Errorf("%s: a redirect should error without retrying: %v", c.typ, err)
		}
	}
}

// Credentials never appear in any channel's error messages (errors go into the audit log and the page).
func TestNoChannelLeaksCredentialsInErrors(t *testing.T) {
	for _, c := range chCases {
		for _, status := range []int{400, 401, 404, 429, 500} {
			capture(t, status, `{"message":"echo `+strings.Join(secretValues(c), " ")+`"}`)
			tg := Target{Type: c.typ, Name: c.typ, Params: c.params}
			err := send(tg, "x", testAlert)
			if err == nil {
				continue
			}
			for _, sv := range secretValues(c) {
				if strings.Contains(scrubbed(err, tg).Error(), sv) {
					t.Errorf("%s/%d: error leaked %q: %v", c.typ, status, sv, err)
				}
			}
		}
	}
}

func secretValues(c chCase) []string {
	var out []string
	for k, v := range c.params {
		if IsSecretParam(c.typ, k) && len(v) >= 4 {
			out = append(out, v)
		}
	}
	return out
}

// Network unreachable: the error is retryable and contains no token from the full address.
func TestNetworkErrorIsRetryableAndScrubbed(t *testing.T) {
	old := client
	defer func() { client = old }()
	client = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF })}
	tg := Target{Type: "slack", Params: P("webhook_url", "https://hooks.slack.com/services/T/B/SECRETPART")}
	err := send(tg, "x", testAlert)
	if err == nil || isPermanent(err) {
		t.Fatalf("network error should be retryable: %v", err)
	}
	if strings.Contains(scrubbed(err, tg).Error(), "SECRETPART") {
		t.Errorf("leak: %v", err)
	}
}

// Validation: remove each required field one at a time; the error must name that field.
func TestEachRequiredFieldIsEnforcedByName(t *testing.T) {
	for _, c := range chCases {
		for _, f := range channelTypes[c.typ].Fields {
			if !f.Required {
				continue
			}
			p := map[string]string{}
			for k, v := range c.params {
				if k != f.Key {
					p[k] = v
				}
			}
			err := Validate([]Target{{Name: "n", Type: c.typ, Params: p}})
			if err == nil || !strings.Contains(err.Error(), f.Label) {
				t.Errorf("%s missing %q: %v", c.typ, f.Label, err)
			}
		}
		if err := Validate([]Target{{Name: "n", Type: c.typ, Params: c.params}}); err != nil {
			t.Errorf("%s complete configuration should pass: %v", c.typ, err)
		}
	}
}

// Registry consistency itself: no duplicate field names, non-empty labels, defaults among the options, groups exist, no duplicate names.
func TestRegistryIsConsistent(t *testing.T) {
	groups := map[string]bool{}
	for _, g := range Groups() {
		groups[g[0]] = true
	}
	names := map[string]string{}
	for _, id := range channelList {
		ct := channelTypes[id]
		if ct.ID != id || ct.Name == "" || ct.Build == nil || !groups[ct.Group] {
			t.Errorf("%s registration is incomplete: %+v", id, ct)
		}
		if other, dup := names[ct.Name]; dup {
			t.Errorf("name %q is used by both %s and %s", ct.Name, other, id)
		}
		names[ct.Name] = id
		keys := map[string]bool{}
		for _, f := range ct.Fields {
			if f.Key == "" || f.Label == "" || keys[f.Key] {
				t.Errorf("%s field %+v is empty or duplicated", id, f)
			}
			keys[f.Key] = true
			if f.Default != "" && len(f.Options) > 0 {
				ok := false
				for _, o := range f.Options {
					ok = ok || o == f.Default
				}
				if !ok {
					t.Errorf("%s.%s default %q is not among the options", id, f.Key, f.Default)
				}
			}
			if f.Required && f.Default != "" {
				t.Errorf("%s.%s required field should not have a default", id, f.Key)
			}
		}
		if len(ct.Fields) == 0 {
			t.Errorf("%s has no fields", id)
		}
	}
}

// Registering the same ID twice: the later registration is ignored, the original is unaffected, and a record is left for tests to find.
func TestRegisterRejectsDuplicates(t *testing.T) {
	if len(registerErrors) != 0 {
		t.Fatalf("built-in channel registration has problems: %v", registerErrors)
	}
	n := len(channelList)
	register(ChannelType{ID: "slack", Name: "impostor", Group: "chat"})
	defer func() { registerErrors = nil }()
	if len(registerErrors) != 1 || len(channelList) != n || channelTypes["slack"].Name != "Slack" {
		t.Errorf("duplicate registration: %v %d/%d %s", registerErrors, len(channelList), n, channelTypes["slack"].Name)
	}
}

// message(): title, summary, dedup key.
func TestMessageShapes(t *testing.T) {
	m := message("body", testAlert)
	if m.Title != "LogBell alert: Port down" || m.Severity != "critical" || m.Text != "body" {
		t.Errorf("%+v", m)
	}
	if !strings.Contains(m.Short, "core-sw1") || !strings.Contains(m.Short, "Gi1/0/3 changed state to down") {
		t.Errorf("summary: %s", m.Short)
	}
	if m2 := message("x", testAlert); m2.DedupKey != m.DedupKey || !strings.HasPrefix(m.DedupKey, "logbell-") || len(m.DedupKey) != 8+16 {
		t.Errorf("dedup key should be stable: %s %s", m.DedupKey, m2.DedupKey)
	}
	other := testAlert
	other.Key = "core-sw2"
	if message("x", other).DedupKey == m.DedupKey {
		t.Error("dedup keys for different devices should differ")
	}
	rec := message("x", recovered())
	if rec.Title != "LogBell recovery: Port down" || rec.Severity != "info" || !rec.Recovered || rec.DedupKey != m.DedupKey {
		t.Errorf("recovery: %+v", rec)
	}
	odd := testAlert
	odd.Severity, odd.Key, odd.Message, odd.Text = "", "LogBell", "", "first line\n  second line"
	if s := message("x", odd); s.Severity != "warning" || s.Short != "LogBell alert: Port down first line second line" {
		t.Errorf("no severity, no device: %+v", s)
	}
	long := testAlert
	long.Message = strings.Repeat("x", 500)
	if n := len([]rune(message("x", long).Short)); n != 140 {
		t.Errorf("summary is at most 140 characters: %d", n)
	}
}

func TestSmallHelpers(t *testing.T) {
	if trimURL(" https://a/b// ") != "https://a/b" || oneLine(" a \n b\t c ") != "a b c" {
		t.Error("trimURL / oneLine")
	}
	if truncRunes("你好世界", 3) != "你好…" || truncRunes("你好", 3) != "你好" {
		t.Error("truncRunes")
	}
	if got := listOf("a, b ,,c"); strings.Join(got, "|") != "a|b|c" {
		t.Errorf("listOf: %v", got)
	}
	if !strings.HasPrefix(basicAuth("u", "p"), "Basic dTpw") {
		t.Errorf("basicAuth: %s", basicAuth("u", "p"))
	}
	if h := hdr("A", "1", "B"); h.Get("A") != "1" || len(h) != 1 {
		t.Errorf("hdr taken in pairs: %v", h)
	}
}

func TestJSONCheckPaths(t *testing.T) {
	chk := jsonCheck("data.code", "0")
	if err := chk([]byte(`{"data":{"code":0}}`)); err != nil {
		t.Errorf("nested field: %v", err)
	}
	for _, body := range []string{`{"data":{"code":1,"msg":"rejected"}}`, `{"data":5}`, `{}`, `nope`, ``} {
		if chk([]byte(body)) == nil {
			t.Errorf("%q should not pass", body)
		}
	}
}

// Channels of unknown type can neither send nor pass validation; validation rules for the old channel types are unaffected.
func TestUnknownAndLegacyTypes(t *testing.T) {
	if err := send(Target{Type: "nope"}, "x", testAlert); err == nil {
		t.Error("unknown type should error")
	}
	if err := Validate([]Target{{Name: "w", Type: "webhook", URL: "https://example.com/h"}}); err != nil {
		t.Errorf("old channel: %v", err)
	}
	if err := Validate([]Target{{Name: "w", Type: "webhook", URL: "nope"}}); err == nil {
		t.Error("address validation for old channels is still there")
	}
	if TypeName("telegram") != "Telegram" || TypeName("dingtalk") != "DingTalk" || TypeName("zzz") != "zzz" {
		t.Errorf("TypeName: %s %s", TypeName("telegram"), TypeName("dingtalk"))
	}
}

// With secret fields removed from the configuration, changes to other fields change the channel "identity" (used to decide whether to reset the failing state).
func TestChannelIdentityIncludesParams(t *testing.T) {
	a := Target{Type: "telegram", Name: "t", Params: P("bot_token", "1", "chat_id", "1")}
	b := Target{Type: "telegram", Name: "t", Params: P("bot_token", "1", "chat_id", "2")}
	c := Target{Type: "telegram", Name: "t", Params: P("chat_id", "1", "bot_token", "1")}
	if key(a) == key(b) || key(a) != key(c) {
		t.Errorf("identity should change with parameters and not with write order: %s %s %s", key(a), key(b), key(c))
	}
}

func hmacHex(key, msg string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))
}

// SMS and Pushover forms are URL-encoded; after decoding, recovery messages must still say recovery.
func TestFormChannelsSayRecovered(t *testing.T) {
	for typ, field := range map[string]string{"46elks": "message", "twilio": "Body", "pushover": "title"} {
		g, err := sendAs(t, typ, paramsOf(typ), recovered())
		if err != nil {
			t.Fatal(err)
		}
		v, _ := url.ParseQuery(g.Body)
		if !strings.Contains(v.Get(field), "recovery") {
			t.Errorf("%s.%s = %q", typ, field, v.Get(field))
		}
	}
	g, _ := sendAs(t, "pushover", paramsOf("pushover"), recovered())
	if v, _ := url.ParseQuery(g.Body); v.Get("priority") != "" {
		t.Error("recovery messages do not use high priority")
	}
}

// Every channel can send with only its required fields filled: empty options must not break the request or add empty fields.
func TestMinimalConfigsSend(t *testing.T) {
	for _, c := range chCases {
		p := map[string]string{}
		for _, f := range channelTypes[c.typ].Fields {
			if f.Required {
				p[f.Key] = c.params[f.Key]
			}
		}
		g, err := sendAs(t, c.typ, p, testAlert)
		if err != nil {
			t.Errorf("%s with only required fields: %v", c.typ, err)
			continue
		}
		if g.Method == "" || g.URL == "" || g.Body == "" {
			t.Errorf("%s sent no request: %+v", c.typ, g)
		}
		if strings.Contains(g.URL, "%!") || strings.Contains(g.Body, "%!") || strings.Contains(g.Body, "<nil>") {
			t.Errorf("%s request has formatting leftovers: %s %s", c.typ, g.URL, g.Body)
		}
	}
}

// Whitespace at both ends of parameters (common from copy-paste) does not affect sending and does not enter the request.
func TestParamsAreTrimmed(t *testing.T) {
	g, err := sendAs(t, "gotify", P("server", "  https://g.example.com/  ", "token", " tk \n"), testAlert)
	if err != nil || g.URL != "https://g.example.com/message" || g.Header.Get("X-Gotify-Key") != "tk" {
		t.Errorf("%v %s %q", err, g.URL, g.Header.Get("X-Gotify-Key"))
	}
	if err := Validate([]Target{{Name: "n", Type: "slack", Params: P("webhook_url", "   ")}}); err == nil {
		t.Error("all whitespace counts as unset")
	}
}

// Test sends take the same path: a success reply counts as success, failure messages are readable and carry no credentials.
func TestSendTestForRegistryChannels(t *testing.T) {
	g := capture(t, 200, `{"ok":true}`)
	tg := Target{Type: "telegram", Name: "tg", Params: P("bot_token", "123:SECRETTOKEN", "chat_id", "9")}
	if err := SendTest(tg); err != nil || g.Method != "POST" || !strings.Contains(g.Body, "test") {
		t.Errorf("test message: %v %s", err, g.Body)
	}
	capture(t, 401, `{"description":"Unauthorized 123:SECRETTOKEN"}`)
	err := SendTest(tg)
	if err == nil || strings.Contains(err.Error(), "SECRETTOKEN") || !strings.Contains(err.Error(), "401") {
		t.Errorf("failure message: %v", err)
	}
}

// Overlong content is truncated to each channel's own limit, on a character boundary (no half characters left).
func TestLimitsCutOnCharacterBoundaries(t *testing.T) {
	long := strings.Repeat("Port", 5000)
	for _, c := range []struct {
		typ string
		max int
	}{{"discord", 2000 * 4}, {"telegram", 4000 * 4}, {"teams", 24000}, {"ntfy", 3800 + 400}, {"pushover", 1000 * 4}} {
		g, err := sendAs(t, c.typ, paramsOf(c.typ), withText(long))
		if err != nil {
			t.Errorf("%s: %v", c.typ, err)
			continue
		}
		if len(g.Body) > c.max+1500 {
			t.Errorf("%s: body is %d bytes, far over the limit", c.typ, len(g.Body))
		}
		if !utf8.ValidString(g.Body) {
			t.Errorf("%s: not valid UTF-8 after truncation", c.typ)
		}
	}
}

func withText(s string) rules.Alert { a := testAlert; a.Message = s; return a }
