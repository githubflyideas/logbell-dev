package notify

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type seen struct {
	Method, URL, Body string
	Header            http.Header
}

// capture swaps the global HTTP client for a fake: it records requests and replies per reply (default 200 and {}).
func capture(t *testing.T, status int, reply string) *seen {
	t.Helper()
	got := &seen{}
	old := client
	client = &http.Client{Timeout: time.Second, CheckRedirect: noRedirect, Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		*got = seen{Method: r.Method, URL: r.URL.String(), Body: string(b), Header: r.Header.Clone()}
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(reply)), Request: r}, nil
	})}
	t.Cleanup(func() { client = old })
	return got
}

var testAlert = rules.Alert{Rule: "Port down", Key: "core-sw1", Severity: "critical", Message: "Gi1/0/3 changed state to down", Time: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC), Count: 1, Window: "5m"}

type chCase struct {
	typ    string
	params map[string]string
	reply  string   // the service's reply (some services carry a result code inside 200)
	method string   // expected method, default POST
	url    string   // the request address should contain this
	header []string // "name: value fragment"
	body   []string // the request body should contain these
}

func P(kv ...string) map[string]string {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

var chCases = []chCase{
	{typ: "discord", params: P("webhook_url", "https://discord.com/api/webhooks/1/abc"), url: "discord.com/api/webhooks/1/abc", body: []string{`"content":"[Logbell alert] Port down`, `"username":"Logbell"`}},
	{typ: "googlechat", params: P("webhook_url", "https://chat.googleapis.com/v1/spaces/X/messages?key=k"), url: "chat.googleapis.com/v1/spaces/X", body: []string{`"text":"[Logbell`}},
	{typ: "line", params: P("token", "TOK", "to", "U123"), url: "api.line.me/v2/bot/message/push", header: []string{"Authorization: Bearer TOK"}, body: []string{`"to":"U123"`, `"type":"text"`}},
	{typ: "matrix", params: P("homeserver", "https://m.example.com/", "room_id", "!room:example.com", "token", "MTOK"), method: "PUT", url: "m.example.com/_matrix/client/v3/rooms/%21room:example.com/send/m.room.message/", header: []string{"Authorization: Bearer MTOK"}, body: []string{`"msgtype":"m.text"`}},
	{typ: "mattermost", params: P("webhook_url", "https://mm.example.com/hooks/abc", "channel", "ops"), url: "mm.example.com/hooks/abc", body: []string{`"channel":"ops"`, `"text":"[Logbell`}},
	{typ: "nextcloudtalk", params: P("host", "https://cloud.example.com", "conversation", "tok123", "bot_secret", "SEC"), url: "cloud.example.com/ocs/v2.php/apps/spreed/api/v1/bot/tok123/message", header: []string{"X-Nextcloud-Talk-Bot-Signature: ", "OCS-APIRequest: true"}, body: []string{`"message":"[Logbell`}},
	{typ: "pumble", params: P("webhook_url", "https://api.pumble.com/workspaces/x"), url: "api.pumble.com/workspaces/x", body: []string{`"attachments"`, `"color":"#DC3645"`}},
	{typ: "rocketchat", params: P("webhook_url", "https://chat.example.com/hooks/a/b", "channel", "#ops"), url: "chat.example.com/hooks/a/b", body: []string{`"channel":"#ops"`, `"text":"[Logbell`}},
	{typ: "signal", params: P("url", "http://127.0.0.1:8080/", "number", "+8613800000000", "recipients", "+8613900000000, +8613700000000"), url: "127.0.0.1:8080/v2/send", body: []string{`"recipients":["+8613900000000","+8613700000000"]`, `"number":"+8613800000000"`}},
	{typ: "slack", params: P("webhook_url", "https://hooks.slack.com/services/T/B/x"), url: "hooks.slack.com/services/T/B/x", body: []string{`"text":"[Logbell`}},
	{typ: "teams", params: P("webhook_url", "https://prod.logic.azure.com/workflows/x"), url: "prod.logic.azure.com/workflows/x", body: []string{`"contentType":"application/vnd.microsoft.card.adaptive"`, `"type":"TextBlock"`}},
	{typ: "telegram", params: P("bot_token", "123:ABC", "chat_id", "-100", "thread_id", "7", "silent", "yes"), reply: `{"ok":true}`, url: "api.telegram.org/bot123:ABC/sendMessage", body: []string{`"chat_id":"-100"`, `"message_thread_id":"7"`, `"disable_notification":true`}},
	{typ: "zohocliq", params: P("webhook_url", "https://cliq.zoho.com/api/v2/bots/x/incoming?zapikey=k"), url: "cliq.zoho.com/api/v2/bots/x/incoming", body: []string{`"text":"[Logbell`}},
	{typ: "bark", params: P("device_key", "DK"), reply: `{"code":200}`, url: "api.day.app/push", body: []string{`"device_key":"DK"`, `"level":"timeSensitive"`, `"group":"Logbell"`}},
	{typ: "gotify", params: P("server", "https://gotify.example.com/", "token", "GT", "priority", "5"), url: "gotify.example.com/message", header: []string{"X-Gotify-Key: GT"}, body: []string{`"priority":5`}},
	{typ: "lunasea", params: P("target", "device", "id", "D1"), url: "notify.lunasea.app/v1/custom/device/D1", body: []string{`"title":"Logbell alert: Port down"`}},
	{typ: "ntfy", params: P("topic", "alerts", "token", "tk_1"), url: "ntfy.sh", header: []string{"Authorization: Bearer tk_1"}, body: []string{`"topic":"alerts"`, `"priority":5`, `"rotating_light"`}},
	{typ: "pushbullet", params: P("token", "PB"), url: "api.pushbullet.com/v2/pushes", header: []string{"Access-Token: PB"}, body: []string{`"type":"note"`}},
	{typ: "pushover", params: P("app_token", "AT", "user_key", "UK"), reply: `{"status":1}`, url: "api.pushover.net/1/messages.json", body: []string{"token=AT", "user=UK", "priority=1"}},
	{typ: "pushy", params: P("api_key", "PK", "to", "/topics/ops"), url: "api.pushy.me/push?api_key=PK", body: []string{`"to":"/topics/ops"`}},
	{typ: "techulus", params: P("api_key", "TK"), url: "push.techulus.com/api/v1/notify/TK", body: []string{`"timeSensitive":true`}},
	{typ: "46elks", params: P("username", "u", "auth_token", "t", "from", "Logbell", "to", "+46700000000"), url: "api.46elks.com/a1/sms", header: []string{"Authorization: Basic "}, body: []string{"to=%2B46700000000", "message="}},
	{typ: "clicksend", params: P("username", "u", "api_key", "k", "to", "+61400000000"), reply: `{"response_code":"SUCCESS"}`, url: "rest.clicksend.com/v3/sms/send", header: []string{"Authorization: Basic "}, body: []string{`"to":"+61400000000"`, `"source":"logbell"`}},
	{typ: "sevenio", params: P("api_key", "K7", "to", "+4915100000000"), url: "gateway.seven.io/api/sms", header: []string{"X-API-Key: K7"}, body: []string{`"to":"+4915100000000"`}},
	{typ: "twilio", params: P("account_sid", "AC1", "auth_token", "T", "from", "+1555", "to", "+1666"), url: "api.twilio.com/2010-04-01/Accounts/AC1/Messages.json", header: []string{"Authorization: Basic "}, body: []string{"To=%2B1666", "From=%2B1555", "Body="}},
	{typ: "brevo", params: P("api_key", "BK", "from", "a@example.com", "to", "x@example.com, y@example.com"), url: "api.brevo.com/v3/smtp/email", header: []string{"Api-Key: BK"}, body: []string{`"email":"y@example.com"`, `"subject":"Logbell alert: Port down"`}},
	{typ: "resend", params: P("api_key", "RK", "from", "Logbell <a@example.com>", "to", "x@example.com"), url: "api.resend.com/emails", header: []string{"Authorization: Bearer RK"}, body: []string{`"to":["x@example.com"]`}},
	{typ: "sendgrid", params: P("api_key", "SG", "from", "a@example.com", "to", "x@example.com"), url: "api.sendgrid.com/v3/mail/send", header: []string{"Authorization: Bearer SG"}, body: []string{`"personalizations"`, `"type":"text/plain"`}},
	{typ: "alerta", params: P("endpoint", "https://alerta.example.com/api/alert", "api_key", "AK"), url: "alerta.example.com/api/alert", header: []string{"Authorization: Key AK"}, body: []string{`"severity":"critical"`, `"environment":"Production"`, `"resource":"core-sw1"`}},
	{typ: "flashduty", params: P("integration_key", "FK"), url: "api.flashcat.cloud/event/push/alert/standard?integration_key=FK", body: []string{`"event_status":"Critical"`}},
	{typ: "goalert", params: P("base_url", "https://ga.example.com/", "token", "GA"), url: "ga.example.com/api/v2/generic/incoming?token=GA", body: []string{`"dedup":"logbell-`}},
	{typ: "grafanaoncall", params: P("webhook_url", "https://oncall.example.com/integrations/v1/webhook/x/"), url: "oncall.example.com/integrations/v1/webhook/x/", body: []string{`"state":"alerting"`}},
	{typ: "opsgenie", params: P("api_key", "OG", "region", "eu"), url: "api.eu.opsgenie.com/v2/alerts", header: []string{"Authorization: GenieKey OG"}, body: []string{`"priority":"P1"`, `"alias":"logbell-`}},
	{typ: "pagerduty", params: P("routing_key", "RK"), url: "events.pagerduty.com/v2/enqueue", body: []string{`"event_action":"trigger"`, `"routing_key":"RK"`, `"severity":"critical"`}},
	{typ: "pagertree", params: P("webhook_url", "https://api.pagertree.com/integration/abc"), url: "api.pagertree.com/integration/abc", body: []string{`"event_type":"create"`, `"Urgency":"high"`}},
	{typ: "signl4", params: P("webhook_url", "https://connect.signl4.com/webhook/abc"), url: "connect.signl4.com/webhook/abc", body: []string{`"X-S4-Status":"new"`, `"X-S4-SourceSystem":"Logbell"`}},
	{typ: "splunkoncall", params: P("rest_url", "https://alert.victorops.com/integrations/generic/20131114/alert/K/ops"), url: "alert.victorops.com/integrations/generic/20131114/alert/K/ops", body: []string{`"message_type":"CRITICAL"`}},
	{typ: "squadcast", params: P("webhook_url", "https://api.squadcast.com/v3/incidents/api/abc"), url: "api.squadcast.com/v3/incidents/api/abc", body: []string{`"status":"trigger"`}},
	{typ: "homeassistant", params: P("url", "http://ha.local:8123/", "token", "HT"), url: "ha.local:8123/api/services/notify/persistent_notification", header: []string{"Authorization: Bearer HT"}, body: []string{`"title":"Logbell alert: Port down"`}},
	{typ: "pushdeer", params: P("key", "PD"), url: "api2.pushdeer.com/message/push", body: []string{`"pushkey":"PD"`, `"type":"markdown"`}},
	{typ: "pushplus", params: P("token", "PP"), reply: `{"code":200}`, url: "www.pushplus.plus/send", body: []string{`"token":"PP"`, `"template":"html"`}},
	{typ: "serverchan", params: P("send_key", "SCT123"), reply: `{"code":0}`, url: "sctapi.ftqq.com/SCT123.send", body: []string{`"desp":"[Logbell`}},
	{typ: "spugpush", params: P("template_key", "SP"), url: "push.spug.cc/send/SP", body: []string{`"content":"[Logbell`}},
	{typ: "wpush", params: P("api_key", "WP"), reply: `{"code":0}`, url: "api.wpush.cn/api/v1/send", body: []string{`"apikey":"WP"`, `"channel":"wechat"`}},
	{typ: "wxpusher", params: P("spt", "SPT_a, SPT_b"), reply: `{"code":1000}`, url: "wxpusher.zjiecode.com/api/send/message/simple-push", body: []string{`"sptList":["SPT_a","SPT_b"]`, `"contentType":1`}},
	{typ: "webex", params: P("token", "WT", "room_id", "ROOM1"), url: "webexapis.com/v1/messages", header: []string{"Authorization: Bearer "}, body: []string{`"roomId":"ROOM1"`, `"text":"[Logbell`}},
	{typ: "zulip", params: P("server", "https://example.zulipchat.com/", "username", "bot@example.zulipchat.com", "api_key", "ZK", "stream", "ops"), reply: `{"result":"success"}`, url: "example.zulipchat.com/api/v1/messages", header: []string{"Authorization: Basic "}, body: []string{"type=stream", "to=ops", "topic=Logbell", "content="}},
	{typ: "chatwork", params: P("token", "CT", "room_id", "12345"), url: "api.chatwork.com/v2/rooms/12345/messages", header: []string{"X-ChatWorkToken: CT"}, body: []string{"body=%5Binfo%5D%5Btitle%5D"}},
	{typ: "kakaowork", params: P("token", "KT", "conversation_id", "CONV1"), reply: `{"success":true}`, url: "api.kakaowork.com/v1/messages.send", header: []string{"Authorization: Bearer "}, body: []string{`"conversation_id":"CONV1"`, `"text":"[Logbell`}},
	{typ: "onebot", params: P("server", "http://127.0.0.1:3000/", "token", "OT", "to", "123456"), reply: `{"status":"ok"}`, url: "127.0.0.1:3000/send_msg", header: []string{"Authorization: Bearer "}, body: []string{`"message_type":"group"`, `"group_id":123456`, `"auto_escape":true`}},
	{typ: "whatsapp", params: P("token", "WA", "phone_number_id", "PHONE1", "to", "5511999999999"), url: "graph.facebook.com/v21.0/PHONE1/messages", header: []string{"Authorization: Bearer "}, body: []string{`"messaging_product":"whatsapp"`, `"to":"5511999999999"`, `"type":"text"`}},
	{typ: "datadog", params: P("api_key", "DD"), reply: `{"status":"ok"}`, url: "api.datadoghq.com/api/v1/events", header: []string{"DD-API-KEY: DD"}, body: []string{`"alert_type":"error"`, `"source_type_name":"logbell"`, `"aggregation_key":"logbell-`}},
	{typ: "apprise", params: P("server", "http://apprise.example.com:8000/", "key", "AK", "tag", "ops"), url: "apprise.example.com:8000/notify/AK", body: []string{`"type":"failure"`, `"tag":"ops"`}},
	{typ: "ifttt", params: P("key", "IK"), url: "maker.ifttt.com/trigger/logbell/with/key/IK", body: []string{`"value1":"Logbell alert: Port down"`, `"value3":"critical"`}},
	{typ: "n8n", params: P("webhook_url", "https://n8n.example.com/webhook/abc"), url: "n8n.example.com/webhook/abc", body: []string{`"title":"Logbell alert: Port down"`, `"severity":"critical"`, `"source":"logbell"`}},
	{typ: "yzj", params: P("webhook_url", "https://www.yunzhijia.com/gateway/robot/webhook/send", "token", "YT"), reply: `{"success":true}`, url: "yunzhijia.com/gateway/robot/webhook/send?yzjtype=0&yzjtoken=YT", body: []string{`"content":"[Logbell`}},
}

func replyOf(c chCase) string {
	if c.reply != "" {
		return c.reply
	}
	return `{}`
}

// Every channel: request address, method, headers, and body match that service's API.
func TestEveryChannelBuildsItsRequest(t *testing.T) {
	for _, c := range chCases {
		got := capture(t, 200, replyOf(c))
		tg := Target{Enabled: true, Name: c.typ, Type: c.typ, Params: c.params}
		if err := Validate([]Target{tg}); err != nil {
			t.Errorf("%s: configuration should pass validation: %v", c.typ, err)
			continue
		}
		if err := send(tg, Text(testAlert), testAlert); err != nil {
			t.Errorf("%s: send failed: %v", c.typ, err)
			continue
		}
		want := c.method
		if want == "" {
			want = "POST"
		}
		if got.Method != want {
			t.Errorf("%s: method %s, want %s", c.typ, got.Method, want)
		}
		if !strings.Contains(got.URL, c.url) {
			t.Errorf("%s: address %s should contain %s", c.typ, got.URL, c.url)
		}
		for _, h := range c.header {
			k, v, _ := strings.Cut(h, ": ")
			if !strings.Contains(got.Header.Get(k), v) || got.Header.Get(k) == "" {
				t.Errorf("%s: header %s = %q, should contain %q", c.typ, k, got.Header.Get(k), v)
			}
		}
		for _, b := range c.body {
			if !strings.Contains(got.Body, b) {
				t.Errorf("%s: body should contain %s, got %s", c.typ, b, truncRunes(got.Body, 300))
			}
		}
	}
}

// Every registered channel must have a case above, so a newly added channel cannot go untested.
func TestEveryChannelHasACase(t *testing.T) {
	have := map[string]bool{}
	for _, c := range chCases {
		have[c.typ] = true
	}
	for _, id := range channelList {
		if !have[id] {
			t.Errorf("channel %s has no test case", id)
		}
	}
	if len(channelList) < 56 || len(Types()) < 62 {
		t.Errorf("channel count: %d added, %d total", len(channelList), len(Types()))
	}
}

// Incident and alerting platforms: recovery sends a resolve/close with the same dedup key as the trigger.
func TestIncidentChannelsResolveWithTheSameKey(t *testing.T) {
	rec := testAlert
	rec.Recovered = true
	for _, c := range chCases {
		switch c.typ {
		case "pagerduty", "opsgenie", "alerta", "flashduty", "goalert", "grafanaoncall", "pagertree", "signl4", "splunkoncall", "squadcast":
		default:
			continue
		}
		got := capture(t, 200, `{}`)
		tg := Target{Type: c.typ, Name: c.typ, Params: c.params}
		send(tg, Text(testAlert), testAlert)
		firing := got.URL + got.Body
		send(tg, Text(rec), rec)
		resolved := got.URL + got.Body
		key := message("", testAlert).DedupKey
		if c.typ != "alerta" && c.typ != "flashduty" || c.typ == "flashduty" {
			if !strings.Contains(firing, key) && c.typ != "alerta" {
				t.Errorf("%s: trigger should carry dedup key %s: %s", c.typ, key, firing)
			}
			if !strings.Contains(resolved, key) && c.typ != "alerta" {
				t.Errorf("%s: recovery should carry the same dedup key: %s", c.typ, resolved)
			}
		}
		if firing == resolved {
			t.Errorf("%s: recovery and trigger requests should differ", c.typ)
		}
		wantWord := map[string]string{"pagerduty": `"event_action":"resolve"`, "opsgenie": "/close?identifierType=alias", "alerta": `"severity":"cleared"`, "flashduty": `"event_status":"Ok"`,
			"goalert": `"action":"close"`, "grafanaoncall": `"state":"ok"`, "pagertree": `"event_type":"resolve"`, "signl4": `"X-S4-Status":"resolved"`,
			"splunkoncall": `"message_type":"RECOVERY"`, "squadcast": `"status":"resolve"`}[c.typ]
		if !strings.Contains(resolved, wantWord) {
			t.Errorf("%s: recovery request should contain %s: %s", c.typ, wantWord, resolved)
		}
	}
}

// Missing required field, non-http(s) address, dropdown value that does not exist: rejected before saving, naming the field.
func TestChannelValidation(t *testing.T) {
	for _, id := range channelList {
		ct := channelTypes[id]
		if err := Validate([]Target{{Name: "x", Type: id}}); err == nil && hasRequired(ct) {
			t.Errorf("%s: empty required fields should be rejected", id)
		}
	}
	if err := Validate([]Target{{Name: "s", Type: "slack", Params: P("webhook_url", "ftp://x")}}); err == nil || !strings.Contains(err.Error(), "Webhook URL") {
		t.Errorf("non-http address: %v", err)
	}
	if err := Validate([]Target{{Name: "o", Type: "opsgenie", Params: P("api_key", "k", "region", "mars")}}); err == nil || !strings.Contains(err.Error(), "us / eu") {
		t.Errorf("dropdown option: %v", err)
	}
	if err := Validate([]Target{{Name: "l", Type: "slack", Params: P("webhook_url", "https://h/"+strings.Repeat("a", 2100))}}); err == nil {
		t.Error("an overlong value should be rejected")
	}
	if err := Validate([]Target{{Name: "t", Type: "nonexistent"}}); err == nil {
		t.Error("unknown type")
	}
}

func hasRequired(ct *ChannelType) bool {
	for _, f := range ct.Fields {
		if f.Required {
			return true
		}
	}
	return false
}

// Credential fields must be marked Secret: tokens, secrets, Webhook addresses carrying tokens.
func TestSecretFieldsAreMarked(t *testing.T) {
	for _, id := range channelList {
		for _, f := range channelTypes[id].Fields {
			k := strings.ToLower(f.Key)
			credential := strings.Contains(k, "token") && k != "thread_id" || strings.Contains(k, "key") && k != "device" || strings.Contains(k, "secret") ||
				k == "webhook_url" && id != "yzj" || k == "rest_url" || k == "spt" || k == "password" || k == "id" && id == "lunasea"
			if credential && !f.Secret && k != "key_id" {
				t.Errorf("%s.%s looks like a credential and should be marked Secret", id, f.Key)
			}
		}
	}
	if !IsSecretParam("telegram", "bot_token") || IsSecretParam("telegram", "chat_id") || IsSecretParam("nope", "x") {
		t.Error("IsSecretParam judgement is wrong")
	}
}

// The list is ordered universal -> chat -> push -> SMS -> email -> incident -> smart home -> regional, by name within a group.
func TestTypeListOrder(t *testing.T) {
	rank := map[string]int{}
	for i, g := range Groups() {
		rank[g[0]] = i
	}
	prev := -1
	for _, ti := range Types() {
		r, ok := rank[ti.Group]
		if !ok {
			t.Fatalf("%s group %q does not exist", ti.ID, ti.Group)
		}
		if r < prev {
			t.Fatalf("group order is wrong: %s", ti.ID)
		}
		prev = r
	}
	seen := map[string]bool{}
	for _, ti := range Types() {
		if seen[ti.ID] {
			t.Errorf("duplicate type %s", ti.ID)
		}
		seen[ti.ID] = true
	}
	for _, old := range []string{"webhook", "dingtalk", "feishu", "wecom", "mail", "smtp"} {
		if !seen[old] {
			t.Errorf("original channel %s must not disappear from the list", old)
		}
	}
}

// Telegram's server says 400/401 (wrong bot token, chat does not exist): permanent failure, no retry.
func TestTelegramPermanentAndRateLimit(t *testing.T) {
	capture(t, 401, `{"ok":false,"description":"Unauthorized"}`)
	err := send(Target{Type: "telegram", Params: P("bot_token", "1:A", "chat_id", "1")}, "x", testAlert)
	if !isPermanent(err) || !strings.Contains(err.Error(), "Unauthorized") {
		t.Fatalf("401 should be a permanent failure: %v", err)
	}
	capture(t, 429, `{"ok":false,"parameters":{"retry_after":17}}`)
	err = send(Target{Type: "telegram", Params: P("bot_token", "1:A", "chat_id", "1")}, "x", testAlert)
	if isPermanent(err) || retryWait(err) != 17*time.Second {
		t.Fatalf("429 should wait 17 seconds as the service asks: %v %v", err, retryWait(err))
	}
	capture(t, 200, `{"ok":false,"description":"chat not found"}`)
	if err = send(Target{Type: "telegram", Params: P("bot_token", "1:A", "chat_id", "1")}, "x", testAlert); err == nil || !strings.Contains(err.Error(), "chat not found") {
		t.Fatalf("ok:false inside HTTP 200 should also error: %v", err)
	}
}

// A wrong reply body (the address points at some other web page) must error, not count as success.
func TestJSONCheckRejectsWrongReplies(t *testing.T) {
	for _, body := range []string{`<html>login</html>`, `{"code":500,"msg":"bad key"}`, `{}`} {
		capture(t, 200, body)
		if err := send(Target{Type: "pushplus", Params: P("token", "T")}, "x", testAlert); err == nil {
			t.Errorf("reply %q should not count as success", body)
		}
	}
	capture(t, 200, `{"code":200}`)
	if err := send(Target{Type: "pushplus", Params: P("token", "T")}, "x", testAlert); err != nil {
		t.Errorf("normal reply: %v", err)
	}
}

// ServerChan 3 keys start with sctp and the address carries the user number.
func TestServerChan3Endpoint(t *testing.T) {
	got := capture(t, 200, `{"code":0}`)
	if err := send(Target{Type: "serverchan", Params: P("send_key", "sctp1234tABCDEF")}, "x", testAlert); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.URL, "https://1234.push.ft07.com/send/sctp1234tABCDEF.send") {
		t.Errorf("ServerChan 3 address: %s", got.URL)
	}
}

// Overlong messages are truncated before sending to length-limited channels.
func TestChannelMessagesAreFitted(t *testing.T) {
	got := capture(t, 200, `{}`)
	long := strings.Repeat("Port Gi1/0/1 down, the peer does not respond\n", 400)
	if err := send(Target{Type: "discord", Params: P("webhook_url", "https://discord.com/api/webhooks/1/a")}, long, testAlert); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Body, "truncated") || len(got.Body) > 8000 {
		t.Errorf("Discord 2000-character limit: body is %d bytes", len(got.Body))
	}
}

// SMS sends only a one-line summary, not the whole body.
func TestSMSUsesShortSummary(t *testing.T) {
	got := capture(t, 200, `{}`)
	if err := send(Target{Type: "sevenio", Params: P("api_key", "k", "to", "+49")}, strings.Repeat("a very long body\n", 100), testAlert); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got.Body, "a very long body") || !strings.Contains(got.Body, "core-sw1") {
		t.Errorf("SMS should be a one-line summary: %s", got.Body)
	}
}
