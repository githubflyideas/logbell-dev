// Package notify pushes alerts to DingTalk / Feishu / WeCom / generic Webhook / the local mail command / SMTP.
package notify

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

// Target is one notification channel, configured in the Web console.
type Target struct {
	Enabled bool   `json:"enabled"`
	Name    string `json:"name"`
	Type    string `json:"type"`   // dingtalk / feishu / wecom / webhook / mail
	URL     string `json:"url"`    // for the mail channel this holds recipients (comma- or space-separated)
	Secret  string `json:"secret"` // DingTalk / Feishu signing secret, optional; for the smtp channel this is the login password

	// The fields below are only for the smtp channel (recipients go in URL).
	Server string `json:"server,omitempty"` // host:port, e.g. smtp.example.com:587
	User   string `json:"user,omitempty"`   // login account; empty means no authentication
	From   string `json:"from,omitempty"`   // sender mailbox
	TLS    string `json:"tls,omitempty"`    // starttls (default) / tls (implicit encryption on port 465) / none (internal relays only)

	// Params holds the settings for registry channels (Telegram, Slack, PagerDuty, ...); see channels.go for the fields.
	Params map[string]string `json:"params,omitempty"`
}

// Validate checks a channel configuration.
func Validate(ts []Target) error {
	for _, t := range ts {
		if channelTypes[t.Type] != nil {
			if err := validateChannel(t); err != nil {
				return err
			}
			continue
		}
		switch t.Type {
		case "dingtalk", "feishu", "wecom", "webhook":
		case "mail":
			if _, err := Recipients(t.URL); err != nil {
				return fmt.Errorf("channel %q: %v", t.Name, err)
			}
			continue
		case "smtp":
			if err := validateSMTP(t); err != nil {
				return fmt.Errorf("channel %q: %v", t.Name, err)
			}
			continue
		default:
			return fmt.Errorf("channel %q has an invalid type: %q", t.Name, t.Type)
		}
		u, err := url.Parse(t.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("channel %q has an invalid URL", t.Name)
		}
		if t.Type == "webhook" {
			if err := validateWebhook(t); err != nil {
				return err
			}
		}
	}
	return nil
}

// SendTest sends one test message synchronously and returns any error for display on the page.
func SendTest(t Target) error {
	a := rules.Alert{Time: time.Now(), Rule: "Test message", Key: "Logbell", Level: "info", Count: 1, Window: "-",
		Message: "This is a test message from Logbell. Receiving it confirms that the notification channel is configured correctly."}
	return scrubbed(send(t, Text(a), a), t)
}

var client = &http.Client{Timeout: 10 * time.Second, CheckRedirect: noRedirect}

func Text(a rules.Alert) string {
	sev := map[string]string{"critical": "🔴 Critical", "warning": "🟠 Warning", "info": "🔵 Info"}[a.Severity]
	var b strings.Builder
	title := "[Logbell alert] "
	if a.Recovered {
		title, sev = "[Logbell recovery] ", "🟢 Recovered"
	}
	b.WriteString(title + a.Rule)
	if sev != "" {
		b.WriteString("  " + sev)
	}
	if a.Text != "" {
		fmt.Fprintf(&b, "\n%s\nTime: %s", a.Text, a.Time.Format("2006-01-02 15:04:05"))
	} else {
		fmt.Fprintf(&b, "\nDevice: %s\nCount: %d in %s\nTime: %s\nLog: %s",
			a.Key, a.Count, a.Window, a.Time.Format("2006-01-02 15:04:05"), a.Message)
	}
	if len(a.Details) > 0 { // recognition details (the ports behind a board-failure judgement)
		b.WriteString("\nDetails: ")
		for i, d := range a.Details {
			if i == 10 {
				fmt.Fprintf(&b, "\n… %d entries in total; see the console for the full list", len(a.Details))
				break
			}
			b.WriteString("\n· " + d)
		}
	}
	return b.String()
}

// Send pushes asynchronously to all targets; failures are only logged.

func send(t Target, text string, a rules.Alert) error {
	if ct := channelTypes[t.Type]; ct != nil {
		return sendChannel(ct, t, text, a)
	}
	switch t.Type {
	case "mail":
		return sendMail(t, text)
	case "smtp":
		return sendSMTP(t, text)
	}
	u := t.URL
	text = fit(t.Type, text)
	var body any
	switch t.Type {
	case "dingtalk":
		if t.Secret != "" {
			ts := fmt.Sprint(time.Now().UnixMilli())
			u += "&timestamp=" + ts + "&sign=" + url.QueryEscape(sign(ts+"\n"+t.Secret, t.Secret))
		}
		body = map[string]any{"msgtype": "text", "text": map[string]string{"content": text}}
		if at := t.Params["at"]; at != "" {
			if at == "all" {
				body.(map[string]any)["at"] = map[string]any{"isAtAll": true}
			} else {
				body.(map[string]any)["at"] = map[string]any{"atMobiles": listOf(at)}
			}
		}
	case "feishu":
		if at := t.Params["at"]; at != "" {
			for _, id := range listOf(at) {
				text += ` <at user_id="` + id + `"></at>`
			}
		}
		m := map[string]any{"msg_type": "text", "content": map[string]string{"text": text}}
		if t.Secret != "" {
			ts := fmt.Sprint(time.Now().Unix())
			m["timestamp"], m["sign"] = ts, sign("", ts+"\n"+t.Secret)
		}
		body = m
	case "wecom":
		tx := map[string]any{"content": text}
		if at := t.Params["at"]; at != "" {
			if at == "all" {
				tx["mentioned_mobile_list"] = []string{"@all"}
			} else {
				tx["mentioned_mobile_list"] = listOf(at)
			}
		}
		body = map[string]any{"msgtype": "text", "text": tx}
	default: // generic webhook, copied from Unagikuma's custom webhook
		req, err := webhookRequest(t, text, a)
		if err != nil {
			return err
		}
		cl, err := webhookClient(t)
		if err != nil {
			return err
		}
		return doLegacy(t, req, cl)
	}
	b, _ := json.Marshal(body) // maps of strings and the Alert struct always marshal
	req, rerr2 := http.NewRequest("POST", u, bytes.NewReader(b))
	if rerr2 != nil {
		return rerr2
	}
	req.Header.Set("Content-Type", "application/json")
	return doLegacy(t, req, client)
}

// doLegacy sends one legacy-channel request and judges the reply:
// non-2xx fails, DingTalk/WeCom/Feishu error codes inside HTTP 200
// fail, and a webhook's success-match must appear in the reply.
func doLegacy(t Target, req *http.Request, cl *http.Client) error {
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }() // the response is fully handled by then
	rb, rerr := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return statusFailure(resp.StatusCode, resp.Header, rb)
	}
	if rerr != nil {
		return fmt.Errorf("cannot read the response: %w", rerr)
	}
	// DingTalk/WeCom return errcode and Feishu returns code / StatusCode, so HTTP 200 can still be a failure
	var r struct {
		ErrCode *int   `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
		Code    *int   `json:"code"`
		Msg     string `json:"msg"`
	}
	if json.Unmarshal(rb, &r) == nil {
		if r.ErrCode != nil && *r.ErrCode != 0 {
			return codeFailure(t.Type, strconv.Itoa(*r.ErrCode), r.ErrMsg)
		}
		if r.Code != nil && *r.Code != 0 {
			return codeFailure(t.Type, strconv.Itoa(*r.Code), r.Msg)
		}
	}
	if match := t.Params["success-match"]; t.Type == "webhook" && match != "" && !strings.Contains(string(rb), match) {
		return fmt.Errorf("the reply does not contain %q; the receiver may not have processed it", match)
	}
	return nil
}

// sign computes HmacSHA256, then base64. DingTalk: key=secret, msg=ts\nsecret; Feishu: key=ts\nsecret, msg=empty.
func sign(msg, key string) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(msg))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}
