package notify

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
)

func init() {
	registerChat()
	registerPush()
	registerSMS()
	registerEmail()
	registerIncident()
	registerRegional()
	registerMainstream()
}

func registerChat() {
	register(ChannelType{ID: "discord", Name: "Discord", Group: "chat", Limit: limit{runes: 2000},
		Fields: []Field{secURL("webhook_url", "Webhook URL", "https://discord.com/api/webhooks/…"), def(f("username", "Display name"), "LogBell")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", p["webhook_url"], map[string]any{"username": p["username"], "content": m.Text})
		}})
	register(ChannelType{ID: "googlechat", Name: "Google Chat", Group: "chat", Limit: limit{runes: 4000},
		Fields: []Field{secURL("webhook_url", "Webhook URL", "https://chat.googleapis.com/v1/spaces/…")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", p["webhook_url"], map[string]any{"text": m.Text})
		}})
	register(ChannelType{ID: "line", Name: "LINE", Group: "chat", Limit: limit{runes: 4900},
		Fields: []Field{req(sec(f("token", "Channel access token"))), req(f("to", "Recipient ID (user, group or room)"))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", "https://api.line.me/v2/bot/message/push", map[string]any{
				"to": p["to"], "messages": []map[string]string{{"type": "text", "text": m.Text}}},
				"Authorization", "Bearer "+p["token"])
		}})
	register(ChannelType{ID: "matrix", Name: "Matrix", Group: "chat",
		Fields: []Field{req(asURL(ph(f("homeserver", "Server URL"), "https://matrix.example.com"))), req(ph(f("room_id", "Room ID"), "!abc:example.com")), req(sec(f("token", "Access token")))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			b := make([]byte, 12)
			rand.Read(b)
			u := trimURL(p["homeserver"]) + "/_matrix/client/v3/rooms/" + url.PathEscape(p["room_id"]) + "/send/m.room.message/" + hex.EncodeToString(b)
			return jsonReq("PUT", u, map[string]string{"msgtype": "m.text", "body": m.Text}, "Authorization", "Bearer "+p["token"])
		}})
	register(ChannelType{ID: "mattermost", Name: "Mattermost", Group: "chat", Limit: limit{runes: 16000},
		Fields: []Field{secURL("webhook_url", "Webhook URL", "https://mm.example.com/hooks/…"), def(f("username", "Display name"), "LogBell"), f("channel", "Channel (optional)")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			body := map[string]string{"username": p["username"], "text": m.Text}
			if p["channel"] != "" {
				body["channel"] = p["channel"]
			}
			return jsonReq("POST", p["webhook_url"], body)
		}})
	register(ChannelType{ID: "nextcloudtalk", Name: "Nextcloud Talk", Group: "chat", Limit: limit{runes: 30000},
		Fields: []Field{req(asURL(ph(f("host", "Nextcloud URL"), "https://cloud.example.com"))), req(f("conversation", "Conversation token")), req(sec(f("bot_secret", "Bot secret")))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			rb := make([]byte, 32)
			rand.Read(rb)
			random := hex.EncodeToString(rb)
			mac := hmac.New(sha256.New, []byte(p["bot_secret"]))
			mac.Write([]byte(random + m.Text))
			r, err := jsonReq("POST", trimURL(p["host"])+"/ocs/v2.php/apps/spreed/api/v1/bot/"+url.PathEscape(p["conversation"])+"/message",
				map[string]any{"message": m.Text, "silent": m.Recovered},
				"X-Nextcloud-Talk-Bot-Random", random, "X-Nextcloud-Talk-Bot-Signature", hex.EncodeToString(mac.Sum(nil)), "OCS-APIRequest", "true")
			return r, err
		}})
	register(ChannelType{ID: "pumble", Name: "Pumble", Group: "chat",
		Fields: []Field{secURL("webhook_url", "Webhook URL", "https://api.pumble.com/workspaces/…")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			color := map[string]string{"critical": "#DC3645", "warning": "#F0A030", "info": "#5BDD8B"}[m.Severity]
			return jsonReq("POST", p["webhook_url"], map[string]any{"attachments": []map[string]string{{"title": m.Title, "text": m.Text, "color": color}}})
		}})
	register(ChannelType{ID: "rocketchat", Name: "Rocket.Chat", Group: "chat",
		Fields: []Field{secURL("webhook_url", "Webhook URL", "https://chat.example.com/hooks/…"), def(f("username", "Display name"), "LogBell"), f("channel", "Channel (optional, for example #ops)")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			body := map[string]string{"text": m.Text, "username": p["username"]}
			if p["channel"] != "" {
				body["channel"] = p["channel"]
			}
			return jsonReq("POST", p["webhook_url"], body)
		}})
	register(ChannelType{ID: "signal", Name: "Signal", Group: "chat", Limit: limit{runes: 4000},
		Fields: []Field{req(asURL(help(ph(f("url", "signal-cli-rest-api URL"), "http://127.0.0.1:8080"), "Requires a self-hosted signal-cli-rest-api"))), req(f("number", "Sender number")), req(help(f("recipients", "Recipient numbers"), "Separate multiple entries with commas"))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", trimURL(p["url"])+"/v2/send", map[string]any{"message": m.Text, "number": p["number"], "recipients": listOf(p["recipients"])})
		}})
	register(ChannelType{ID: "slack", Name: "Slack", Group: "chat", Limit: limit{runes: 38000},
		Fields: []Field{secURL("webhook_url", "Webhook URL", "https://hooks.slack.com/services/…"), def(f("username", "Display name"), "LogBell")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", p["webhook_url"], map[string]string{"text": m.Text, "username": p["username"]})
		}})
	register(ChannelType{ID: "teams", Name: "Microsoft Teams", Group: "chat", Limit: limit{bytes: 24000},
		Fields: []Field{secURL("webhook_url", "Workflows webhook URL", "https://….logic.azure.com/…")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			card := map[string]any{"type": "AdaptiveCard", "version": "1.4", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
				"body": []map[string]any{{"type": "TextBlock", "text": m.Text, "wrap": true}}}
			return jsonReq("POST", p["webhook_url"], map[string]any{"type": "message",
				"attachments": []map[string]any{{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}}})
		}})
	register(ChannelType{ID: "telegram", Name: "Telegram", Group: "chat", Limit: limit{runes: 4000},
		Fields: []Field{req(sec(ph(f("bot_token", "Bot token"), "123456:ABC-DEF…"))), req(f("chat_id", "Chat ID")), f("thread_id", "Topic ID (optional)"),
			opts(def(f("silent", "Silent delivery (no sound)"), "no"), "no", "yes"), def(asURL(f("server", "API URL")), "https://api.telegram.org")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			body := map[string]any{"chat_id": p["chat_id"], "text": m.Text, "disable_notification": p["silent"] == "yes",
				"link_preview_options": map[string]bool{"is_disabled": true}}
			if p["thread_id"] != "" {
				body["message_thread_id"] = p["thread_id"]
			}
			r, err := jsonReq("POST", trimURL(p["server"])+"/bot"+p["bot_token"]+"/sendMessage", body)
			r.Check = jsonCheck("ok", "true")
			return r, err
		}})
	register(ChannelType{ID: "zohocliq", Name: "Zoho Cliq", Group: "chat",
		Fields: []Field{secURL("webhook_url", "Webhook URL", "https://cliq.zoho.com/api/v2/…")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", p["webhook_url"], map[string]string{"text": m.Text})
		}})
}

func registerPush() {
	register(ChannelType{ID: "bark", Name: "Bark (iOS)", Group: "push",
		Fields: []Field{def(asURL(f("server", "Server URL")), "https://api.day.app"), req(sec(f("device_key", "Device key"))), def(f("group", "Group"), "LogBell")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			level := "active"
			if m.Severity == "critical" {
				level = "timeSensitive"
			}
			r, err := jsonReq("POST", trimURL(p["server"])+"/push", map[string]string{"device_key": p["device_key"], "title": m.Title, "body": m.Text, "group": p["group"], "level": level})
			r.Check = jsonCheck("code", "200")
			return r, err
		}})
	register(ChannelType{ID: "gotify", Name: "Gotify", Group: "push",
		Fields: []Field{req(asURL(ph(f("server", "Server URL"), "https://gotify.example.com"))), req(sec(f("token", "Application token"))), def(f("priority", "Priority (0-10)"), "8")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			prio := 8
			if n := atoi(p["priority"]); n >= 0 && n <= 10 {
				prio = n
			}
			return jsonReq("POST", trimURL(p["server"])+"/message", map[string]any{"title": m.Title, "message": m.Text, "priority": prio}, "X-Gotify-Key", p["token"])
		}})
	register(ChannelType{ID: "lunasea", Name: "LunaSea", Group: "push",
		Fields: []Field{opts(def(f("target", "Send to"), "user"), "user", "device"), req(sec(f("id", "User or device ID")))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", "https://notify.lunasea.app/v1/custom/"+p["target"]+"/"+url.PathEscape(p["id"]), map[string]string{"title": m.Title, "body": m.Text})
		}})
	register(ChannelType{ID: "ntfy", Name: "ntfy", Group: "push", Limit: limit{bytes: 3800},
		Fields: []Field{def(asURL(f("server", "Server URL")), "https://ntfy.sh"), req(f("topic", "Topic")), sec(help(f("token", "Access token (optional)"), "Required for a self-hosted server with authentication; use either this or user name and password")), f("username", "User name (optional)"), sec(f("password", "Password (optional)"))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			prio := map[string]int{"critical": 5, "warning": 4, "info": 3}[m.Severity]
			tag := "warning"
			if m.Recovered {
				tag = "white_check_mark"
			} else if m.Severity == "critical" {
				tag = "rotating_light"
			}
			kv := []string{}
			if p["token"] != "" {
				kv = append(kv, "Authorization", "Bearer "+p["token"])
			} else if p["username"] != "" {
				kv = append(kv, "Authorization", basicAuth(p["username"], p["password"]))
			}
			return jsonReq("POST", trimURL(p["server"]), map[string]any{"topic": p["topic"], "title": m.Title, "message": m.Text, "priority": prio, "tags": []string{tag}}, kv...)
		}})
	register(ChannelType{ID: "pushbullet", Name: "Pushbullet", Group: "push",
		Fields: []Field{req(sec(f("token", "Access token")))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", "https://api.pushbullet.com/v2/pushes", map[string]string{"type": "note", "title": m.Title, "body": m.Text}, "Access-Token", p["token"])
		}})
	register(ChannelType{ID: "pushover", Name: "Pushover", Group: "push", Limit: limit{runes: 1000},
		Fields: []Field{req(sec(f("app_token", "Application token"))), req(sec(f("user_key", "User key"))), f("device", "Device name (optional)")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			v := url.Values{"token": {p["app_token"]}, "user": {p["user_key"]}, "title": {m.Title}, "message": {m.Text}}
			if m.Severity == "critical" {
				v.Set("priority", "1")
			}
			if p["device"] != "" {
				v.Set("device", p["device"])
			}
			r := formReq("https://api.pushover.net/1/messages.json", v)
			r.Check = jsonCheck("status", "1")
			return r, nil
		}})
	register(ChannelType{ID: "pushy", Name: "Pushy", Group: "push",
		Fields: []Field{req(sec(f("api_key", "API Key"))), req(help(f("to", "Device token or topic"), "Write a topic as /topics/name"))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", "https://api.pushy.me/push?api_key="+url.QueryEscape(p["api_key"]), map[string]any{
				"to": p["to"], "data": map[string]string{"message": m.Text}, "notification": map[string]string{"title": m.Title, "body": m.Text}})
		}})
	register(ChannelType{ID: "techulus", Name: "Push by Techulus", Group: "push",
		Fields: []Field{req(sec(f("api_key", "API Key")))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", "https://push.techulus.com/api/v1/notify/"+url.PathEscape(p["api_key"]), map[string]any{"title": m.Title, "body": m.Text, "timeSensitive": m.Severity == "critical"})
		}})
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int(c-'0')
		if n > 1000 {
			return -1
		}
	}
	if s == "" {
		return -1
	}
	return n
}

func registerSMS() {
	register(ChannelType{ID: "46elks", Name: "46elks", Group: "sms", Limit: limit{runes: 600},
		Fields: []Field{req(f("username", "API user name")), req(sec(f("auth_token", "API password"))), req(f("from", "Sender number or name")), req(f("to", "Recipient number (with country code)"))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return formReq("https://api.46elks.com/a1/sms", url.Values{"from": {p["from"]}, "to": {p["to"]}, "message": {m.Short}}, "Authorization", basicAuth(p["username"], p["auth_token"])), nil
		}})
	register(ChannelType{ID: "clicksend", Name: "ClickSend SMS", Group: "sms",
		Fields: []Field{req(f("username", "User name")), req(sec(f("api_key", "API Key"))), req(f("to", "Recipient number (with country code)")), def(f("from", "Sender name"), "LogBell")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			r, err := jsonReq("POST", "https://rest.clicksend.com/v3/sms/send", map[string]any{"messages": []map[string]string{{"body": asciiOnly(m.Short), "to": p["to"], "from": p["from"], "source": "logbell"}}},
				"Authorization", basicAuth(p["username"], p["api_key"]))
			r.Check = jsonCheck("response_code", "SUCCESS")
			return r, err
		}})
	register(ChannelType{ID: "sevenio", Name: "seven.io SMS", Group: "sms",
		Fields: []Field{req(sec(f("api_key", "API Key"))), req(f("to", "Recipient number (with country code)")), def(f("from", "Sender name"), "LogBell")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", "https://gateway.seven.io/api/sms", map[string]string{"to": p["to"], "from": p["from"], "text": m.Short}, "X-API-Key", p["api_key"])
		}})
	register(ChannelType{ID: "twilio", Name: "Twilio SMS", Group: "sms", Limit: limit{runes: 1500},
		Fields: []Field{req(f("account_sid", "Account SID")), req(sec(f("auth_token", "Auth Token"))), req(f("from", "Sender number")), req(f("to", "Recipient number (with country code)"))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return formReq("https://api.twilio.com/2010-04-01/Accounts/"+url.PathEscape(p["account_sid"])+"/Messages.json",
				url.Values{"To": {p["to"]}, "From": {p["from"]}, "Body": {m.Short}}, "Authorization", basicAuth(p["account_sid"], p["auth_token"])), nil
		}})
}

// asciiOnly strips non-ASCII characters: ClickSend's SMS channel does not accept Chinese.
func asciiOnly(s string) string {
	return strings.Map(func(r rune) rune {
		if r > 127 {
			return -1
		}
		return r
	}, s)
}

func registerEmail() {
	addrs := func(s string) []map[string]string {
		var out []map[string]string
		for _, a := range listOf(s) {
			out = append(out, map[string]string{"email": a})
		}
		return out
	}
	register(ChannelType{ID: "brevo", Name: "Brevo (email API)", Group: "email",
		Fields: []Field{req(sec(f("api_key", "API Key"))), req(f("from", "Sender address")), req(help(f("to", "Recipients"), "Separate multiple entries with commas"))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", "https://api.brevo.com/v3/smtp/email", map[string]any{"sender": map[string]string{"email": p["from"], "name": "LogBell"}, "to": addrs(p["to"]),
				"subject": m.Title, "htmlContent": "<p>" + strings.ReplaceAll(htmlEscape(m.Text), "\n", "<br>") + "</p>"}, "api-key", p["api_key"], "Accept", "application/json")
		}})
	register(ChannelType{ID: "resend", Name: "Resend (email API)", Group: "email",
		Fields: []Field{req(sec(f("api_key", "API Key"))), req(ph(f("from", "Sender"), "LogBell <alert@example.com>")), req(help(f("to", "Recipients"), "Separate multiple entries with commas"))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", "https://api.resend.com/emails", map[string]any{"from": p["from"], "to": listOf(p["to"]), "subject": m.Title, "text": m.Text}, "Authorization", "Bearer "+p["api_key"])
		}})
	register(ChannelType{ID: "sendgrid", Name: "SendGrid (email API)", Group: "email",
		Fields: []Field{req(sec(f("api_key", "API Key"))), req(f("from", "Sender address")), req(help(f("to", "Recipients"), "Separate multiple entries with commas"))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", "https://api.sendgrid.com/v3/mail/send", map[string]any{"personalizations": []map[string]any{{"to": addrs(p["to"])}},
				"from": map[string]string{"email": p["from"]}, "subject": m.Title, "content": []map[string]string{{"type": "text/plain", "value": m.Text}}}, "Authorization", "Bearer "+p["api_key"])
		}})
}

func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func registerIncident() {
	register(ChannelType{ID: "alerta", Name: "Alerta", Group: "incident",
		Fields: []Field{req(asURL(ph(f("endpoint", "Alert endpoint URL"), "https://alerta.example.com/api/alert"))), req(sec(f("api_key", "API Key"))), def(f("environment", "Environment"), "Production")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			sev := map[string]string{"critical": "critical", "warning": "warning", "info": "informational"}[m.Severity]
			if m.Recovered {
				sev = "cleared"
			}
			return jsonReq("POST", p["endpoint"], map[string]any{"environment": p["environment"], "severity": sev, "resource": m.Alert.Key, "event": m.Alert.Rule,
				"text": m.Text, "service": []string{"LogBell"}, "group": "logbell", "origin": "logbell", "type": "logAlert", "tags": []string{"logbell"}}, "Authorization", "Key "+p["api_key"])
		}})
	register(ChannelType{ID: "flashduty", Name: "FlashDuty", Group: "incident",
		Fields: []Field{req(sec(f("integration_key", "Integration push key")))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			st := map[string]string{"critical": "Critical", "warning": "Warning", "info": "Info"}[m.Severity]
			if m.Recovered {
				st = "Ok"
			}
			return jsonReq("POST", "https://api.flashcat.cloud/event/push/alert/standard?integration_key="+url.QueryEscape(p["integration_key"]), map[string]any{
				"event_status": st, "alert_key": m.DedupKey, "title_rule": m.Title, "description": m.Text, "labels": map[string]string{"source": "logbell", "rule": m.Alert.Rule, "host": m.Alert.Key}})
		}})
	register(ChannelType{ID: "goalert", Name: "GoAlert", Group: "incident",
		Fields: []Field{req(asURL(ph(f("base_url", "Server URL"), "https://goalert.example.com"))), req(sec(f("token", "Generic API token")))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			body := map[string]string{"summary": truncRunes(m.Title, 120), "details": m.Text, "dedup": m.DedupKey}
			if m.Recovered {
				body["action"] = "close"
			}
			return jsonReq("POST", trimURL(p["base_url"])+"/api/v2/generic/incoming?token="+url.QueryEscape(p["token"]), body)
		}})
	register(ChannelType{ID: "grafanaoncall", Name: "Grafana OnCall", Group: "incident",
		Fields: []Field{secURL("webhook_url", "Integration webhook URL", "https://oncall.example.com/integrations/v1/webhook/…")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			state := "alerting"
			if m.Recovered {
				state = "ok"
			}
			return jsonReq("POST", p["webhook_url"], map[string]string{"alert_uid": m.DedupKey, "title": m.Title, "message": m.Text, "state": state})
		}})
	register(ChannelType{ID: "opsgenie", Name: "Opsgenie", Group: "incident",
		Fields: []Field{req(sec(f("api_key", "API Key"))), opts(def(f("region", "Region"), "us"), "us", "eu")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			base := "https://api.opsgenie.com/v2/alerts"
			if p["region"] == "eu" {
				base = "https://api.eu.opsgenie.com/v2/alerts"
			}
			auth := "GenieKey " + p["api_key"]
			if m.Recovered {
				return jsonReq("POST", base+"/"+url.PathEscape(m.DedupKey)+"/close?identifierType=alias", map[string]string{"source": "LogBell"}, "Authorization", auth)
			}
			prio := map[string]string{"critical": "P1", "warning": "P3", "info": "P5"}[m.Severity]
			return jsonReq("POST", base, map[string]string{"message": truncRunes(m.Title, 130), "alias": m.DedupKey, "description": m.Text, "source": "LogBell", "priority": prio}, "Authorization", auth)
		}})
	register(ChannelType{ID: "pagerduty", Name: "PagerDuty", Group: "incident",
		Fields: []Field{req(sec(f("routing_key", "Integration routing key (Events API v2)")))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			body := map[string]any{"routing_key": p["routing_key"], "event_action": "trigger", "dedup_key": m.DedupKey}
			if m.Recovered {
				body["event_action"] = "resolve"
			} else {
				body["payload"] = map[string]any{"summary": truncRunes(m.Title+" "+m.Alert.Key, 1000), "source": "LogBell", "severity": m.Severity,
					"custom_details": map[string]string{"detail": m.Text}}
			}
			return jsonReq("POST", "https://events.pagerduty.com/v2/enqueue", body)
		}})
	register(ChannelType{ID: "pagertree", Name: "PagerTree", Group: "incident",
		Fields: []Field{secURL("webhook_url", "Integration URL", "https://api.pagertree.com/integration/…")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			ev, urgency := "create", map[string]string{"critical": "high", "warning": "medium", "info": "low"}[m.Severity]
			if m.Recovered {
				ev = "resolve"
			}
			return jsonReq("POST", p["webhook_url"], map[string]string{"event_type": ev, "Id": m.DedupKey, "Title": m.Title, "Description": m.Text, "Urgency": urgency})
		}})
	register(ChannelType{ID: "signl4", Name: "SIGNL4", Group: "incident",
		Fields: []Field{secURL("webhook_url", "Webhook URL", "https://connect.signl4.com/webhook/…")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			st := "new"
			if m.Recovered {
				st = "resolved"
			}
			return jsonReq("POST", p["webhook_url"], map[string]string{"title": m.Title, "message": m.Text, "X-S4-ExternalID": m.DedupKey, "X-S4-Status": st, "X-S4-SourceSystem": "LogBell"})
		}})
	register(ChannelType{ID: "splunkoncall", Name: "Splunk On-Call (VictorOps)", Group: "incident",
		Fields: []Field{secURL("rest_url", "REST integration URL (with API key and routing key)", "https://alert.victorops.com/integrations/generic/20131114/alert/KEY/ROUTING")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			mt := map[string]string{"critical": "CRITICAL", "warning": "WARNING", "info": "INFO"}[m.Severity]
			if m.Recovered {
				mt = "RECOVERY"
			}
			return jsonReq("POST", p["rest_url"], map[string]string{"message_type": mt, "entity_id": m.DedupKey, "entity_display_name": m.Title, "state_message": m.Text, "monitoring_tool": "LogBell"})
		}})
	register(ChannelType{ID: "squadcast", Name: "SquadCast", Group: "incident",
		Fields: []Field{secURL("webhook_url", "Webhook URL", "https://api.squadcast.com/v3/incidents/api/…")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			st := "trigger"
			if m.Recovered {
				st = "resolve"
			}
			return jsonReq("POST", p["webhook_url"], map[string]any{"message": m.Title, "description": m.Text, "status": st, "event_id": m.DedupKey, "source": "logbell", "tags": map[string]any{}})
		}})
	register(ChannelType{ID: "homeassistant", Name: "Home Assistant", Group: "home",
		Fields: []Field{req(asURL(ph(f("url", "Home Assistant URL"), "http://homeassistant.local:8123"))), req(sec(f("token", "Long-lived access token"))), def(help(f("service", "Notification service name"), "notify.<name>; persistent_notification appears in the dashboard"), "persistent_notification")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", trimURL(p["url"])+"/api/services/notify/"+url.PathEscape(p["service"]), map[string]string{"title": m.Title, "message": m.Text}, "Authorization", "Bearer "+p["token"])
		}})
}

var sctpKey = regexp.MustCompile(`^sctp(\d+)t`)

func registerRegional() {
	register(ChannelType{ID: "pushdeer", Name: "PushDeer", Group: "regional",
		Fields: []Field{req(sec(f("key", "PushKey"))), def(asURL(f("server", "Server URL (change for self-hosting)")), "https://api2.pushdeer.com")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", trimURL(p["server"])+"/message/push", map[string]string{"pushkey": p["key"], "text": "## " + m.Title, "desp": strings.ReplaceAll(m.Text, "\n", "\n\n"), "type": "markdown"})
		}})
	register(ChannelType{ID: "pushplus", Name: "PushPlus", Group: "regional",
		Fields: []Field{req(sec(f("token", "Token")))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			r, err := jsonReq("POST", "https://www.pushplus.plus/send", map[string]string{"token": p["token"], "title": m.Title, "content": strings.ReplaceAll(htmlEscape(m.Text), "\n", "<br>"), "template": "html"})
			r.Check = jsonCheck("code", "200")
			return r, err
		}})
	register(ChannelType{ID: "serverchan", Name: "ServerChan", Group: "regional",
		Fields: []Field{req(sec(f("send_key", "SendKey")))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			u := "https://sctapi.ftqq.com/" + url.PathEscape(p["send_key"]) + ".send"
			if g := sctpKey.FindStringSubmatch(p["send_key"]); g != nil { // ServerChan 3: the address carries the user number
				u = "https://" + g[1] + ".push.ft07.com/send/" + url.PathEscape(p["send_key"]) + ".send"
			}
			r, err := jsonReq("POST", u, map[string]string{"title": m.Title, "desp": m.Text})
			r.Check = jsonCheck("code", "0")
			return r, err
		}})
	register(ChannelType{ID: "spugpush", Name: "Spug push", Group: "regional",
		Fields: []Field{req(sec(f("template_key", "Push template key")))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", "https://push.spug.cc/send/"+url.PathEscape(p["template_key"]), map[string]string{"title": m.Title, "content": m.Text})
		}})
	register(ChannelType{ID: "wpush", Name: "WPush", Group: "regional",
		Fields: []Field{req(sec(f("api_key", "API Key"))), opts(def(f("channel", "Delivery method"), "wechat"), "wechat", "sms", "mail", "feishu", "dingtalk", "webhook")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			r, err := jsonReq("POST", "https://api.wpush.cn/api/v1/send", map[string]string{"apikey": p["api_key"], "title": m.Title, "content": m.Text, "channel": p["channel"]})
			r.Check = jsonCheck("code", "0")
			return r, err
		}})
	register(ChannelType{ID: "wxpusher", Name: "WxPusher", Group: "regional",
		Fields: []Field{req(sec(help(f("spt", "SPT"), "Separate multiple entries with commas")))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			r, err := jsonReq("POST", "https://wxpusher.zjiecode.com/api/send/message/simple-push", map[string]any{"content": m.Text, "summary": truncRunes(m.Title, 100), "contentType": 1, "sptList": listOf(p["spt"])})
			r.Check = jsonCheck("code", "1000")
			return r, err
		}})
	register(ChannelType{ID: "yzj", Name: "Yunzhijia bot", Group: "regional",
		Fields: []Field{req(asURL(f("webhook_url", "Webhook URL"))), req(sec(f("token", "Token")))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			u := p["webhook_url"] + map[bool]string{true: "&", false: "?"}[strings.Contains(p["webhook_url"], "?")] + "yzjtype=0&yzjtoken=" + url.QueryEscape(p["token"])
			r, err := jsonReq("POST", u, map[string]string{"content": m.Text})
			r.Check = jsonCheck("success", "true")
			return r, err
		}})
}

// registerMainstream adds the mainstream services the catalogue was missing,
// following the same shape as Unagikuma's webhook presets: real fields per
// service, secret marking, and a success check where the API reports errors
// inside HTTP 200.
func registerMainstream() {
	register(ChannelType{ID: "webex", Name: "Cisco Webex", Group: "chat", Limit: limit{runes: 7000},
		Fields: []Field{req(sec(f("token", "Bot access token"))), req(f("room_id", "Room ID"))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", "https://webexapis.com/v1/messages", map[string]string{"roomId": p["room_id"], "text": m.Text},
				"Authorization", "Bearer "+p["token"])
		}})
	register(ChannelType{ID: "zulip", Name: "Zulip", Group: "chat", Limit: limit{runes: 9000},
		Fields: []Field{req(asURL(ph(f("server", "Server URL"), "https://example.zulipchat.com"))), req(ph(f("username", "Bot email address"), "bot@example.zulipchat.com")), req(sec(f("api_key", "API key"))), req(f("stream", "Stream")), def(f("topic", "Topic"), "LogBell")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			r := formReq(trimURL(p["server"])+"/api/v1/messages", url.Values{"type": {"stream"}, "to": {p["stream"]}, "topic": {p["topic"]}, "content": {m.Text}},
				"Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(p["username"]+":"+p["api_key"])))
			r.Check = jsonCheck("result", "success")
			return r, nil
		}})
	register(ChannelType{ID: "chatwork", Name: "Chatwork", Group: "chat", Limit: limit{runes: 10000},
		Fields: []Field{req(sec(f("token", "API token"))), req(f("room_id", "Room ID"))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return formReq("https://api.chatwork.com/v2/rooms/"+url.PathEscape(p["room_id"])+"/messages",
				url.Values{"body": {"[info][title]" + m.Title + "[/title]" + m.Text + "[/info]"}}, "X-ChatWorkToken", p["token"]), nil
		}})
	register(ChannelType{ID: "kakaowork", Name: "KakaoWork", Group: "chat", Limit: limit{runes: 4000},
		Fields: []Field{req(sec(ph(f("token", "Bot app key"), "bot app key"))), req(ph(f("conversation_id", "Session ID"), "conversation id"))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			r, err := jsonReq("POST", "https://api.kakaowork.com/v1/messages.send", map[string]string{"conversation_id": p["conversation_id"], "text": m.Text},
				"Authorization", "Bearer "+p["token"])
			r.Check = jsonCheck("success", "true")
			return r, err
		}})
	register(ChannelType{ID: "onebot", Name: "OneBot (QQ)", Group: "chat", Limit: limit{runes: 4500},
		Fields: []Field{req(asURL(ph(f("server", "OneBot URL"), "http://127.0.0.1:3000"))), sec(f("token", "Access token (optional)")), opts(def(f("message_type", "Send to"), "group"), "group", "private"), req(ph(f("to", "Group or QQ number"), "group / QQ number"))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			body := map[string]any{"message_type": p["message_type"], "message": m.Text, "auto_escape": true}
			if p["message_type"] == "private" {
				body["user_id"] = atoi64(p["to"])
			} else {
				body["group_id"] = atoi64(p["to"])
			}
			hdr := []string{}
			if p["token"] != "" {
				hdr = []string{"Authorization", "Bearer " + p["token"]}
			}
			r, err := jsonReq("POST", trimURL(p["server"])+"/send_msg", body, hdr...)
			r.Check = jsonCheck("status", "ok")
			return r, err
		}})
	register(ChannelType{ID: "whatsapp", Name: "WhatsApp Cloud API", Group: "chat", Limit: limit{runes: 4096},
		Fields: []Field{req(sec(f("token", "Access token"))), req(ph(f("phone_number_id", "Phone number ID"), "phone number id")), req(ph(f("to", "Recipient number (with country code)"), "5511999999999"))},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", "https://graph.facebook.com/v21.0/"+url.PathEscape(p["phone_number_id"])+"/messages",
				map[string]any{"messaging_product": "whatsapp", "to": p["to"], "type": "text", "text": map[string]string{"body": m.Text}},
				"Authorization", "Bearer "+p["token"])
		}})
	register(ChannelType{ID: "datadog", Name: "Datadog (event)", Group: "incident",
		Fields: []Field{req(sec(f("api_key", "API key"))), opts(def(f("site", "Site"), "datadoghq.com"), "datadoghq.com", "datadoghq.eu", "us3.datadoghq.com", "us5.datadoghq.com", "ap1.datadoghq.com", "ddog-gov.com")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			alertType := "error"
			if m.Recovered {
				alertType = "success"
			} else if m.Severity == "info" {
				alertType = "info"
			} else if m.Severity == "warning" {
				alertType = "warning"
			}
			r, err := jsonReq("POST", "https://api."+p["site"]+"/api/v1/events",
				map[string]any{"title": m.Title, "text": m.Text, "alert_type": alertType, "aggregation_key": "logbell-" + m.DedupKey, "source_type_name": "logbell"},
				"DD-API-KEY", p["api_key"])
			r.Check = jsonCheck("status", "ok")
			return r, err
		}})
	register(ChannelType{ID: "apprise", Name: "Apprise API", Group: "push",
		Fields: []Field{req(asURL(ph(f("server", "Apprise API URL"), "http://apprise.example.com:8000"))), req(sec(f("key", "Configuration key"))), f("tag", "Tag (optional)")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			typ := "failure"
			if m.Recovered {
				typ = "success"
			} else if m.Severity != "critical" {
				typ = "warning"
			}
			body := map[string]string{"title": m.Title, "body": m.Text, "type": typ}
			if p["tag"] != "" {
				body["tag"] = p["tag"]
			}
			return jsonReq("POST", trimURL(p["server"])+"/notify/"+url.PathEscape(p["key"]), body)
		}})
	register(ChannelType{ID: "ifttt", Name: "IFTTT Webhooks", Group: "automation",
		Fields: []Field{req(sec(f("key", "Webhook key"))), def(f("event", "Event name"), "logbell")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", "https://maker.ifttt.com/trigger/"+url.PathEscape(p["event"])+"/with/key/"+url.PathEscape(p["key"]),
				map[string]string{"value1": m.Title, "value2": m.Text, "value3": m.Severity})
		}})
	register(ChannelType{ID: "n8n", Name: "n8n (Webhook node)", Group: "automation",
		Fields: []Field{secURL("webhook_url", "Webhook URL", "https://n8n.example.com/webhook/…")},
		Build: func(p map[string]string, m Msg) (Req, error) {
			return jsonReq("POST", p["webhook_url"], map[string]string{"title": m.Title, "body": m.Text, "severity": m.Severity, "source": "logbell"})
		}})
}

func atoi64(s string) int64 {
	var n int64
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int64(c-'0')
	}
	return n
}
