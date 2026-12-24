package notify

// Notification channel registry: each channel is just "a set of fields + a function turning an alert into an HTTP request".
// The channel kinds and ordering follow Uptime Kuma (universal / chat / push / SMS / email / incident alerting / smart home / regional),
// keeping only the roughly 50 useful for operations. DingTalk, Feishu, WeCom, generic Webhook, and mail keep their original implementations and configuration format.

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/githubflyideas/logbell/internal/rules"
)

// Field is one setting of a channel; the page builds its form from these.
type Field struct {
	Key         string    `json:"key"`
	Label       string    `json:"label"`
	Placeholder string    `json:"placeholder,omitempty"`
	Help        string    `json:"help,omitempty"`
	Default     string    `json:"default,omitempty"`
	Options     []string  `json:"options,omitempty"`      // non-empty means a dropdown
	OptionNames []string  `json:"option_names,omitempty"` // display names for Options, same order; empty means show the values
	Required    bool      `json:"required,omitempty"`
	Secret      bool      `json:"secret,omitempty"`   // tokens, secrets, addresses carrying tokens: stored encrypted, never echoed on the page
	URL         bool      `json:"url,omitempty"`      // must be an http(s) address
	Examples    []Example `json:"examples,omitempty"` // ready templates the form offers for this field
}

// Example is a ready request body for a common receiving API, as in
// Unagikuma: the form fills it in and only the text needs changing.
type Example struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Body string `json:"body"`
}

// Msg is one alert handed to each channel.
type Msg struct {
	Title     string // one-line title
	Text      string // full body
	Short     string // one-line summary for length-limited channels such as SMS
	Severity  string // critical / warning / info
	Recovered bool
	DedupKey  string // an alert's start and recovery share one key (incident systems close the incident by it)
	Alert     rules.Alert
}

// Req is the HTTP request to send.
type Req struct {
	Method string
	URL    string
	Header http.Header
	Body   []byte
	// Check additionally inspects the reply body when the status is fine (some services carry error codes inside HTTP 200); nil means 2xx is success.
	Check func(body []byte) error
}

// ChannelType is one kind of channel.
type ChannelType struct {
	ID     string
	Name   string
	Group  string
	Fields []Field
	Limit  limit // message length limit; zero means unlimited
	Build  func(p map[string]string, m Msg) (Req, error)
}

// Groups (in page order).
var groupNames = []struct{ ID, Name string }{
	{"universal", "General"}, {"chat", "Chat and collaboration"}, {"push", "Mobile push"}, {"sms", "SMS"},
	{"email", "Email"}, {"incident", "On-call and alerting platforms"}, {"automation", "Automation"}, {"home", "Smart home"}, {"regional", "Services in mainland China"},
}

var channelTypes = map[string]*ChannelType{}

// registerErrors records problems found at registration (duplicate IDs) for tests to check; at runtime they do not cause an exit.
var registerErrors []string

func register(t ChannelType) {
	if _, dup := channelTypes[t.ID]; dup {
		registerErrors = append(registerErrors, "duplicate channel type "+t.ID)
		return
	}
	channelTypes[t.ID] = &t
	channelList = append(channelList, t.ID)
}

var channelList []string

// TypeInfo is the channel description used by the page.
type TypeInfo struct {
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	Group  string  `json:"group"`
	Legacy bool    `json:"legacy,omitempty"` // the original few, with fixed forms
	Fields []Field `json:"fields,omitempty"`
}

// Where the original channels sit in the list: DingTalk, Feishu, and WeCom under regional services, Webhook under universal, mail under email.
// legacyInfos carries the same field definitions as every other channel
// (label, placeholder, help, required, secret, options), following the
// Unagikuma webhook pattern, so the page renders one uniform form for all
// 62 types. Legacy stays true only because storage keeps the original
// url/secret/server fields instead of the params map.
// webhookExamples are the request bodies of the APIs a custom webhook is
// most often pointed at, copied from Unagikuma. {{.Text}} is the whole
// message (title and body).
var webhookExamples = []Example{
	{"wecom-app", "WeCom application message (touser, agentid)", `{"touser":"@all","msgtype":"text","agentid":1000002,"text":{"content":"{{.Text}}"}}`},
	{"wecom-bot", "WeCom group bot", `{"msgtype":"text","text":{"content":"{{.Text}}"}}`},
	{"dingtalk", "DingTalk bot", `{"msgtype":"text","text":{"content":"{{.Text}}"},"at":{"isAtAll":false}}`},
	{"feishu", "Feishu bot", `{"msg_type":"text","content":{"text":"{{.Text}}"}}`},
	{"slack", "Slack, Mattermost, Rocket.Chat", `{"text":"{{.Text}}"}`},
	{"discord", "Discord", `{"content":"{{.Text}}","allowed_mentions":{"parse":[]}}`},
	{"telegram", "Telegram Bot API (chat_id)", `{"chat_id":"123456789","text":"{{.Text}}"}`},
	{"generic", "Generic JSON (all fields)", `{"title":"{{.Title}}","kind":"{{.Kind}}","status":"{{.StatusText}}","rule":"{{.Name}}","target":"{{.Target}}","detail":"{{.Detail}}"}`},
}

var legacyInfos = []TypeInfo{
	{ID: "webhook", Name: "Generic webhook", Group: "universal", Legacy: true, Fields: []Field{
		{Key: "url", Label: "Webhook URL", Placeholder: "https://example.com/hook", Required: true, Secret: true, URL: true},
		{Key: "method", Label: "HTTP method", Default: "POST", Options: []string{"POST", "PUT", "GET"}},
		{Key: "body_type", Label: "Request body", Default: "json",
			Options:     []string{"json", "multipart", "custom"},
			OptionNames: []string{"Preset - application/json", "Preset - multipart/form-data", "Custom content"},
			Help:        "Preset JSON sends {\"text\":…,\"alert\":{…}}; preset multipart sends the form fields msg and alert; custom content follows the body template below"},
		{Key: "content-type", Label: "Content type", Default: "json", Options: []string{"json", "form", "text"},
			Help: "Type of the custom content: json is application/json, form is application/x-www-form-urlencoded, text is text/plain"},
		{Key: "body", Label: "Body template", Placeholder: "{\"touser\":\"ops\",\"text\":\"{{.Text}}\"}", Examples: webhookExamples,
			Help: "Available: {{.Text}} full text, {{.Title}} title, {{.Name}} rule, {{.Target}} device, {{.StatusText}} status, {{.Detail}} details, {{msg}}. Uptime Kuma syntax is also supported: {% if heartbeatJSON.status == 1 %}…{% else %}…{% endif %}, {{ monitorJSON.name }}, {{ monitorJSON.hostname }}, {{ heartbeatJSON.msg }}, {{ heartbeatJSON.localDateTime }} (status 1 = recovered, 0 = alert). Leave empty to send the preset JSON. Variables are escaped for JSON and form types"},
		{Key: "success-match", Label: "Reply text that indicates success", Placeholder: "\"code\":0", Help: "Optional. If set, a reply without this text counts as a failed delivery"},
		{Key: "headers", Label: "Request headers", Placeholder: "Authorization: Bearer abc", Secret: true,
			Help: "One per line, as Name: value. Put JSON content in the body template above, not here. Headers carrying credentials are stored as secrets and their values are not listed"},
		{Key: "proxy", Label: "Proxy", Placeholder: "http://proxy.example.com:3128 | socks5://… | env", Secret: true},
		{Key: "ca-file", Label: "CA certificate file", Placeholder: "/etc/ssl/company-ca.pem", Help: "Optional. Path of the CA file when the receiver uses a self-signed or private CA certificate"},
		{Key: "insecure", Label: "Skip certificate verification", Default: "no", Options: []string{"no", "yes"}},
	}},
	{ID: "dingtalk", Name: "DingTalk bot", Group: "regional", Legacy: true, Fields: []Field{
		{Key: "url", Label: "Webhook URL", Placeholder: "https://oapi.dingtalk.com/robot/send?access_token=…", Required: true, Secret: true, URL: true},
		{Key: "secret", Label: "Signing secret (optional)", Placeholder: "SEC…", Help: "Required when DingTalk signing is enabled", Secret: true},
		{Key: "at", Label: "Mobile numbers to mention (optional)", Placeholder: "13800000000, 13900000000", Help: "Separate with commas; all mentions everyone"},
	}},
	{ID: "feishu", Name: "Feishu bot", Group: "regional", Legacy: true, Fields: []Field{
		{Key: "url", Label: "Webhook URL", Placeholder: "https://open.feishu.cn/open-apis/bot/v2/hook/…", Required: true, Secret: true, URL: true},
		{Key: "secret", Label: "Signing secret (optional)", Help: "Required when Feishu signature verification is enabled", Secret: true},
		{Key: "at", Label: "User open_id to mention (optional)", Placeholder: "ou_…", Help: "Separate with commas; all mentions everyone"},
	}},
	{ID: "wecom", Name: "WeCom bot", Group: "regional", Legacy: true, Fields: []Field{
		{Key: "url", Label: "Webhook URL", Placeholder: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=…", Required: true, Secret: true, URL: true},
		{Key: "at", Label: "Mobile numbers to mention (optional)", Placeholder: "13800000000", Help: "Separate with commas; all mentions everyone"},
	}},
	{ID: "mail", Name: "Email (local mail command)", Group: "email", Legacy: true, Fields: []Field{
		{Key: "url", Label: "Recipients", Placeholder: "ops@example.com, noc@example.com", Help: "Email addresses or local user names, separated with commas", Required: true},
	}},
	{ID: "smtp", Name: "Email (direct SMTP)", Group: "email", Legacy: true, Fields: []Field{
		{Key: "url", Label: "Recipients", Placeholder: "ops@example.com, noc@example.com", Help: "Full email addresses, separated with commas", Required: true},
		{Key: "server", Label: "SMTP server", Placeholder: "smtp.example.com:587", Required: true},
		{Key: "tls", Label: "Encryption", Default: "starttls", Options: []string{"starttls", "tls", "none"}},
		{Key: "from", Label: "Sender", Placeholder: "logbell@example.com", Required: true},
		{Key: "user", Label: "Sign-in account (optional)", Placeholder: "logbell@example.com"},
		{Key: "secret", Label: "Sign-in password (optional)", Help: "Leave empty without a sign-in account", Secret: true},
	}},
}

// Types returns all channels, sorted by group and name.
func Types() []TypeInfo {
	all := append([]TypeInfo(nil), legacyInfos...)
	for _, id := range channelList {
		t := channelTypes[id]
		all = append(all, TypeInfo{ID: t.ID, Name: t.Name, Group: t.Group, Fields: t.Fields})
	}
	rank := map[string]int{}
	for i, g := range groupNames {
		rank[g.ID] = i
	}
	sort.SliceStable(all, func(i, j int) bool {
		if rank[all[i].Group] != rank[all[j].Group] {
			return rank[all[i].Group] < rank[all[j].Group]
		}
		return all[i].Name < all[j].Name
	})
	return all
}

// Groups returns group IDs and display names, in page order.
func Groups() [][2]string {
	out := make([][2]string, len(groupNames))
	for i, g := range groupNames {
		out[i] = [2]string{g.ID, g.Name}
	}
	return out
}

// IsSecretParam reports whether a parameter of a channel type is a credential (stored encrypted, never echoed).
func IsSecretParam(typ, key string) bool {
	if t := channelTypes[typ]; t != nil {
		for _, f := range t.Fields {
			if f.Key == key {
				return f.Secret
			}
		}
	}
	for _, t := range legacyInfos {
		if t.ID == typ {
			for _, f := range t.Fields {
				if f.Key == key {
					return f.Secret
				}
			}
		}
	}
	return false
}

// withDefaults fills in defaults and trims surrounding whitespace.
func (t *ChannelType) params(raw map[string]string) map[string]string {
	p := map[string]string{}
	for _, f := range t.Fields {
		v := strings.TrimSpace(raw[f.Key])
		if v == "" {
			v = f.Default
		}
		p[f.Key] = v
	}
	return p
}

// validateChannel checks required fields, address format, and dropdown choices.
func validateChannel(t Target) error {
	ct := channelTypes[t.Type]
	p := ct.params(t.Params)
	for _, f := range ct.Fields {
		v := p[f.Key]
		if v == "" {
			if f.Required {
				return fmt.Errorf("channel %q: \"%s\" is required", t.Name, f.Label)
			}
			continue
		}
		if f.URL {
			u, err := url.Parse(v)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return fmt.Errorf("channel %q: \"%s\" must be a full URL starting with http:// or https://", t.Name, f.Label)
			}
		}
		if len(f.Options) > 0 {
			ok := false
			for _, o := range f.Options {
				ok = ok || o == v
			}
			if !ok {
				return fmt.Errorf("channel %q: \"%s\" accepts only %s", t.Name, f.Label, strings.Join(f.Options, " / "))
			}
		}
		if len(v) > 2000 {
			return fmt.Errorf("channel %q: \"%s\" is too long", t.Name, f.Label)
		}
	}
	return nil
}

// message shapes one alert into the forms each channel needs.
func message(text string, a rules.Alert) Msg {
	sev := a.Severity
	if sev != "critical" && sev != "info" {
		sev = "warning"
	}
	title := "Logbell alert: " + a.Rule
	if a.Recovered {
		title, sev = "Logbell recovery: "+a.Rule, "info"
	}
	short := title
	if a.Key != "" && a.Key != "Logbell" {
		short += " (" + a.Key + ")"
	}
	if a.Message != "" {
		short += " " + oneLine(a.Message)
	} else if a.Text != "" {
		short += " " + oneLine(a.Text)
	}
	sum := sha1.Sum([]byte(a.Rule + "\x00" + a.Key))
	return Msg{Title: title, Text: text, Short: truncRunes(short, 140), Severity: sev, Recovered: a.Recovered,
		DedupKey: "logbell-" + hex.EncodeToString(sum[:8]), Alert: a}
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

func truncRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// sendChannel sends one alert through a registry channel.
func sendChannel(ct *ChannelType, t Target, text string, a rules.Alert) error {
	m := message(fitTo(ct.Limit, text), a)
	req, err := ct.Build(ct.params(t.Params), m)
	if err != nil {
		return &failure{msg: err.Error(), permanent: true}
	}
	return do(req)
}

// do sends the request and classifies failures by status code and reply body.
func do(r Req) error {
	hr, err := http.NewRequest(r.Method, r.URL, bytes.NewReader(r.Body))
	if err != nil {
		return &failure{msg: "invalid URL: " + err.Error(), permanent: true}
	}
	for k, v := range r.Header {
		hr.Header[k] = v
	}
	resp, err := client.Do(hr)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }() // the response is fully handled by then
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return statusFailure(resp.StatusCode, resp.Header, body)
	}
	if rerr != nil {
		return fmt.Errorf("cannot read the response: %w", rerr)
	}
	if r.Check != nil {
		return r.Check(body)
	}
	return nil
}

// ---- small helpers for building requests ----

func hdr(kv ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Set(kv[i], kv[i+1])
	}
	return h
}

func jsonReq(method, u string, body any, kv ...string) (Req, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return Req{}, err
	}
	h := hdr(kv...)
	h.Set("Content-Type", "application/json")
	return Req{Method: method, URL: u, Header: h, Body: b}, nil
}

func formReq(u string, v url.Values, kv ...string) Req {
	h := hdr(kv...)
	h.Set("Content-Type", "application/x-www-form-urlencoded")
	return Req{Method: "POST", URL: u, Header: h, Body: []byte(v.Encode())}
}

func basicAuth(user, pass string) string {
	r := http.Request{Header: http.Header{}}
	r.SetBasicAuth(user, pass)
	return r.Header.Get("Authorization")
}

func trimURL(s string) string { return strings.TrimRight(strings.TrimSpace(s), "/") }

// listOf splits a comma-, semicolon-, or whitespace-separated string.
func listOf(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' })
}

// jsonCheck requires the reply to be JSON with field (which may be written a.b) equal to ok; otherwise it errors, carrying the service's own explanation.
func jsonCheck(field, ok string) func([]byte) error {
	return func(body []byte) error {
		var m map[string]any
		if json.Unmarshal(body, &m) != nil {
			return errors.New("the service did not reply with JSON; the URL may be wrong")
		}
		var v any = m
		for _, k := range strings.Split(field, ".") {
			mm, isMap := v.(map[string]any)
			if !isMap {
				return fmt.Errorf("the reply has no %s", field)
			}
			v = mm[k]
		}
		if fmt.Sprint(v) != ok {
			why := replyReason(body)
			return &failure{msg: fmt.Sprintf("%s=%v %s", field, v, why)}
		}
		return nil
	}
}

func f(key, label string) Field             { return Field{Key: key, Label: label} }
func req(fl Field) Field                    { fl.Required = true; return fl }
func sec(fl Field) Field                    { fl.Secret = true; return fl }
func ph(fl Field, placeholder string) Field { fl.Placeholder = placeholder; return fl }
func def(fl Field, d string) Field          { fl.Default = d; return fl }
func help(fl Field, h string) Field         { fl.Help = h; return fl }
func asURL(fl Field) Field                  { fl.URL = true; return fl }
func opts(fl Field, o ...string) Field      { fl.Options = o; return fl }
func secURL(key, label, p string) Field     { return req(sec(asURL(ph(f(key, label), p)))) }
