package notify

// Generic webhook, copied from Unagikuma's custom webhook: method,
// content type (json/form/text), body template with ready examples,
// success-match, custom headers, and network options (proxy, CA file,
// skip certificate verification). On top of that the Uptime Kuma body
// presets: preset application/json, preset multipart/form-data, or
// custom content. Headers are "Name: value" lines validated up front, so
// pasting a JSON body into the headers box gets a plain hint instead of
// a raw net/http error at send time.

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/githubflyideas/logbell/internal/rules"
)

// parseHeaders parses "Name: value" lines into an http.Header, rejecting
// anything that is not a valid header line with a hint the page can show.
func parseHeaders(s string) (http.Header, error) {
	h := http.Header{}
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return nil, fmt.Errorf("the request headers contain JSON, which looks like a request body. Choose custom content as the request body and put it in the body template; headers are one per line as Name: value, for example Authorization: Bearer abc")
	}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || !validHeaderName(k) {
			return nil, fmt.Errorf("invalid request header %q: one per line as Name: value, for example Authorization: Bearer abc. Put JSON content in the body template", line)
		}
		if hasControl(v) {
			return nil, fmt.Errorf("request header %q has illegal characters in its value", k)
		}
		h.Set(k, v)
	}
	return h, nil
}

// validHeaderName reports whether k is an RFC 7230 token.
func validHeaderName(k string) bool {
	if k == "" {
		return false
	}
	for _, c := range []byte(k) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)):
		default:
			return false
		}
	}
	return true
}

func hasControl(s string) bool {
	for _, c := range s {
		if c < 0x20 && c != '\t' || c == 0x7f {
			return true
		}
	}
	return false
}

// validateWebhook checks the generic webhook's options at save/test time,
// mirroring Unagikuma's validation of the same fields.
func validateWebhook(t Target) error {
	p := t.Params
	switch strings.ToUpper(p["method"]) {
	case "", "POST", "PUT", "GET":
	default:
		return fmt.Errorf("channel %q: the HTTP method must be POST, PUT or GET", t.Name)
	}
	switch p["body_type"] {
	case "", "json", "multipart", "custom":
	default:
		return fmt.Errorf("channel %q: the request body must be Preset - application/json, Preset - multipart/form-data or Custom content", t.Name)
	}
	switch p["content-type"] {
	case "", "json", "form", "text":
	default:
		return fmt.Errorf("channel %q: the content type must be json, form or text", t.Name)
	}
	if len(p["body"]) > 8000 {
		return fmt.Errorf("channel %q: the body template is too long", t.Name)
	}
	if err := validateKumaTemplate(p["body"]); err != nil {
		return fmt.Errorf("channel %q: %v", t.Name, err)
	}
	if proxy := strings.TrimSpace(p["proxy"]); proxy != "" && proxy != "env" {
		u, err := url.Parse(proxy)
		if err != nil || u.Host == "" {
			return fmt.Errorf("channel %q: the proxy must be a URL such as http://proxy:3128, or env to use the environment variables", t.Name)
		}
		switch u.Scheme {
		case "http", "https", "socks5", "socks5h":
		default:
			return fmt.Errorf("channel %q: the proxy must start with http://, https://, socks5:// or socks5h://", t.Name)
		}
	}
	switch strings.ToLower(strings.TrimSpace(p["insecure"])) {
	case "", "yes", "no", "true", "false", "on", "off", "1", "0":
	default:
		return fmt.Errorf("channel %q: skip certificate verification accepts only yes or no", t.Name)
	}
	if _, err := parseHeaders(p["headers"]); err != nil {
		return fmt.Errorf("channel %q: %v", t.Name, err)
	}
	return nil
}

func yes(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "true", "on", "1":
		return true
	}
	return false
}

// webhookRequest builds the generic webhook's request: method, URL
// (template names allowed, for GET hooks), body and headers.
func webhookRequest(t Target, text string, a rules.Alert) (*http.Request, error) {
	method := strings.ToUpper(t.Params["method"])
	if method == "" {
		method = http.MethodPost
	}
	b, ct, err := webhookBody(t, text, a)
	if err != nil {
		return nil, err
	}
	u := t.URL
	if strings.Contains(u, "{{") {
		u = renderTemplate(u, text, a, "form") // values are query-escaped
	}
	if method == http.MethodGet {
		b = nil
	}
	req, err := http.NewRequest(method, u, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", ct)
	if t.Params["headers"] != "" {
		h, err := parseHeaders(t.Params["headers"])
		if err != nil {
			return nil, &failure{msg: err.Error(), permanent: true}
		}
		for k, v := range h {
			req.Header[k] = v
		}
	}
	return req, nil
}

// webhookBody builds the request body and its Content-Type.
func webhookBody(t Target, text string, a rules.Alert) ([]byte, string, error) {
	switch t.Params["body_type"] {
	case "", "json":
		b, err := json.Marshal(map[string]any{"text": text, "alert": a})
		return b, "application/json", err
	case "multipart":
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		alertJSON, _ := json.Marshal(a)              // the Alert struct always marshals
		_ = w.WriteField("msg", text)                // writing to a bytes.Buffer cannot fail
		_ = w.WriteField("alert", string(alertJSON)) // writing to a bytes.Buffer cannot fail
		if err := w.Close(); err != nil {
			return nil, "", err
		}
		return buf.Bytes(), w.FormDataContentType(), nil
	case "custom":
		ct := t.Params["content-type"]
		if ct == "" {
			ct = "json"
		}
		if strings.TrimSpace(t.Params["body"]) == "" {
			// No template: the preset JSON payload, as in Unagikuma.
			b, err := json.Marshal(map[string]any{"text": text, "alert": a})
			return b, "application/json", err
		}
		contentType := map[string]string{
			"json": "application/json",
			"form": "application/x-www-form-urlencoded",
			"text": "text/plain; charset=utf-8",
		}[ct]
		return []byte(renderTemplate(t.Params["body"], text, a, ct)), contentType, nil
	}
	return nil, "", fmt.Errorf("invalid request body type: %q", t.Params["body_type"])
}

// renderTemplate substitutes {{.Text}} and friends (Unagikuma's names,
// plus {{msg}}) and the Uptime Kuma syntax ({% if heartbeatJSON.status %},
// {{ monitorJSON.name }}, {{ heartbeatJSON.msg }}, ...). For JSON and form
// bodies values are escaped so quotes, newlines, & and = in the alert text
// cannot break the surrounding shape; {{alert}} stays raw JSON.
func renderTemplate(tmpl, text string, a rules.Alert, ct string) string {
	m := message(text, a)
	alertJSON, _ := json.Marshal(a) // the Alert struct always marshals
	kind, status, kumaStatus := "PROBLEM", "Alert", "0"
	if a.Recovered {
		kind, status, kumaStatus = "RECOVERY", "Recovered", "1"
	}
	host := a.Host
	if host == "" {
		host = a.Addr
	}
	if host == "" {
		host = a.Key
	}
	typ := a.Source
	if typ == "" {
		typ = "syslog"
	}
	detail := a.Message
	if detail == "" {
		detail = a.Text
	}
	localTime := a.Time.Local().Format("2006-01-02 15:04:05")
	raw := map[string]string{
		".Text": text, ".Title": m.Title, ".Name": a.Rule,
		".Target": a.Key, ".Kind": kind, ".StatusText": status,
		".Severity": m.Severity, ".Detail": detail,
		".Host": host, ".Addr": a.Addr, ".Key": a.Key, ".Rule": a.Rule,
		".Level": a.Level, ".Window": a.Window, ".Time": localTime,
		"msg": text, "text": text, "title": m.Title,
		"severity": m.Severity, "rule": a.Rule, "key": a.Key,
		"monitorJSON.name": a.Rule, "monitorJSON.type": typ,
		"monitorJSON.hostname": host, "monitorJSON.url": a.Addr,
		"monitorJSON.id": a.Key, "monitorJSON.active": "true",
		"heartbeatJSON.status": kumaStatus, "heartbeatJSON.msg": detail,
		"heartbeatJSON.localDateTime": localTime, "heartbeatJSON.time": localTime,
		"heartbeatJSON.ping": "", "heartbeatJSON.duration": "",
		"heartbeatJSON.important": "true",
	}
	out := renderKumaIf(tmpl, raw)
	esc := func(s string) string {
		switch ct {
		case "json":
			b, _ := json.Marshal(s) // a string always marshals
			return string(b[1 : len(b)-1])
		case "form":
			return url.QueryEscape(s)
		}
		return s
	}
	// Longest names first so {{monitorJSON.name}} is not shadowed, and
	// tolerate any spacing inside the braces: {{msg}}, {{ msg }}, {{  msg  }}.
	names := make([]string, 0, len(raw))
	for name := range raw {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	for _, name := range names {
		re := regexp.MustCompile(`\{\{\s*` + regexp.QuoteMeta(name) + `\s*\}\}`)
		out = re.ReplaceAllLiteralString(out, esc(raw[name]))
	}
	out = regexp.MustCompile(`\{\{\s*alert\s*\}\}`).ReplaceAllLiteralString(out, string(alertJSON))
	return out
}

// webhookClient is the HTTP client a webhook channel uses: the shared
// one unless the channel sets a proxy, a CA file or insecure=yes, as in
// Unagikuma. Transports are cached and bounded.
var webhookTransports = struct {
	sync.Mutex
	m map[string]*http.Transport
}{m: map[string]*http.Transport{}}

const maxWebhookTransports = 64

func webhookClient(t Target) (*http.Client, error) {
	proxy := strings.TrimSpace(t.Params["proxy"])
	ca := strings.TrimSpace(t.Params["ca-file"])
	insecure := yes(t.Params["insecure"])
	if proxy == "" && ca == "" && !insecure {
		return client, nil
	}
	var pem []byte
	if ca != "" {
		var err error
		if pem, err = os.ReadFile(ca); err != nil {
			return nil, &failure{msg: "cannot read the CA certificate file: " + ca, permanent: true}
		}
	}
	key := fmt.Sprintf("%s|%v|%s|%x", proxy, insecure, ca, sha256.Sum256(pem))
	webhookTransports.Lock()
	defer webhookTransports.Unlock()
	tr, ok := webhookTransports.m[key]
	if !ok {
		tr = &http.Transport{ForceAttemptHTTP2: true}
		switch {
		case proxy == "env":
			tr.Proxy = http.ProxyFromEnvironment
		case proxy != "":
			u, err := url.Parse(proxy)
			if err != nil || u.Host == "" {
				return nil, &failure{msg: "invalid proxy URL", permanent: true}
			}
			tr.Proxy = http.ProxyURL(u)
		}
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if pem != nil {
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pem) {
				return nil, &failure{msg: "no certificate in the CA certificate file: " + ca, permanent: true}
			}
			cfg.RootCAs = pool
		}
		cfg.InsecureSkipVerify = insecure //nolint:gosec // opt-in per channel, as in Unagikuma
		tr.TLSClientConfig = cfg
		if len(webhookTransports.m) >= maxWebhookTransports {
			for _, old := range webhookTransports.m {
				old.CloseIdleConnections()
			}
			clear(webhookTransports.m)
		}
		webhookTransports.m[key] = tr
	}
	return &http.Client{Timeout: client.Timeout, CheckRedirect: noRedirect, Transport: tr}, nil
}
