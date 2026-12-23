package notify

// The approach in this file comes from Unagikuma's notification module (proven in production):
// 1. Use each service's own error codes to tell "permanent failure" (wrong token, keyword mismatch, message rejected: retrying is pointless) from "try again later" (rate limit);
// 2. Truncate overlong messages to each service's documented limit; better to say "truncated" than have the whole alert rejected and lost;
// 3. Strip addresses, tokens, and secrets from error messages before display or logging (a Webhook address is itself a credential);
// 4. Do not follow redirects (a redirect could carry the message and signature to another host).

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// failure is one undelivered delivery, carrying the service's view on whether to retry.
type failure struct {
	msg        string
	permanent  bool          // the same request will fail every time (wrong token, message rejected); retrying is pointless
	retryAfter time.Duration // the service asked to wait this long before resending (rate limit); 0 means it did not say
}

func (f *failure) Error() string { return f.msg }

// isPermanent reports whether retrying this failure could still help.
func isPermanent(err error) bool {
	var f *failure
	return errors.As(err, &f) && f.permanent
}

// retryWait returns the wait the service requested (0 if it did not say).
func retryWait(err error) time.Duration {
	var f *failure
	if errors.As(err, &f) {
		return f.retryAfter
	}
	return 0
}

type codeRule struct {
	permanent bool
	wait      time.Duration
}

var (
	permanentCode = codeRule{permanent: true}
	// DingTalk and WeCom bots allow 20 messages a minute; sending past that gets blocked for longer.
	minuteLimit = codeRule{wait: time.Minute}
)

// Error codes each service returns under HTTP 200. Anything not in the table is treated as temporary.
var serviceCodes = map[string]map[string]codeRule{
	"feishu": {
		"19001": permanentCode, // webhook token invalid
		"19002": permanentCode, // message format
		"19021": permanentCode, // signature or timestamp
		"19022": permanentCode, // caller IP not allowlisted
		"19024": permanentCode, // keyword not in the message
		"11232": {wait: 10 * time.Second},
	},
	"dingtalk": {
		"300001": permanentCode, "300005": permanentCode, // token
		"310000": permanentCode,                         // keyword, signature, or IP check
		"400013": permanentCode, "40035": permanentCode, // message format
		"460101": permanentCode, // message too long
		"130101": minuteLimit,
	},
	"wecom": {
		"93000": permanentCode,                                                 // webhook key invalid
		"40008": permanentCode, "44004": permanentCode, "40058": permanentCode, // message format or length
		"45009": minuteLimit,
	},
}

// statusFailure classifies a non-2xx HTTP status.
func statusFailure(status int, h http.Header, body []byte) *failure {
	f := &failure{msg: fmt.Sprintf("HTTP %d", status)}
	if why := replyReason(body); why != "" {
		f.msg += ": " + why
	}
	switch {
	case status >= 300 && status < 400:
		f.msg = fmt.Sprintf("HTTP %d: the URL redirects; enter the final webhook URL (redirects are not followed for security)", status)
		f.permanent = true
	case status == 400 || status == 401 || status == 403 || status == 404 || status == 405 || status == 410 || status == 413 || status == 422:
		f.permanent = true
	case status == 429:
		f.retryAfter = retryAfter(h, body)
	}
	return f
}

// retryAfter reads the wait a rate-limiting service requested: the Retry-After header (seconds or a date), or the field Telegram/Discord put in the body.
func retryAfter(h http.Header, body []byte) time.Duration {
	if v := strings.TrimSpace(h.Get("Retry-After")); v != "" {
		if n, err := strconv.ParseFloat(v, 64); err == nil && n > 0 {
			return time.Duration(n * float64(time.Second))
		}
		if t, err := http.ParseTime(v); err == nil {
			if d := time.Until(t); d > 0 {
				return d
			}
		}
	}
	var j struct {
		RetryAfter float64 `json:"retry_after"`
		Parameters struct {
			RetryAfter float64 `json:"retry_after"`
		} `json:"parameters"`
	}
	if json.Unmarshal(body, &j) == nil {
		if n := max(j.RetryAfter, j.Parameters.RetryAfter); n > 0 {
			return time.Duration(n * float64(time.Second))
		}
	}
	return 0
}

// replyReason extracts the service's own stated reason: a common JSON field, or a short piece of plain text; an HTML error page explains nothing.
func replyReason(body []byte) string {
	var m map[string]any
	if json.Unmarshal(body, &m) == nil {
		for _, k := range []string{"description", "message", "errmsg", "msg", "error", "errors", "Message", "info"} {
			switch v := m[k].(type) {
			case string:
				if v != "" {
					return sanitize(v, 160)
				}
			case []any:
				if len(v) > 0 {
					return sanitize(fmt.Sprint(v[0]), 160)
				}
			case map[string]any:
				if s, ok := v["message"].(string); ok && s != "" {
					return sanitize(s, 160)
				}
			}
		}
		return ""
	}
	s := strings.Join(strings.Fields(string(body)), " ")
	if s == "" || strings.HasPrefix(s, "<") {
		return ""
	}
	return sanitize(s, 160)
}

// sanitize collapses whitespace and truncates to n characters.
func sanitize(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > n {
		s = string([]rune(s)[:n]) + "…"
	}
	return s
}

// codeFailure turns a service error code inside HTTP 200 into a failure (with the permanent/rate-limit judgement).
func codeFailure(kind, code, text string) *failure {
	rule := serviceCodes[kind][code]
	return &failure{msg: fmt.Sprintf("error %s: %s", code, text), permanent: rule.permanent, retryAfter: rule.wait}
}

// ---- message length ----

// limit is the longest text a service accepts (0 = unlimited in that unit).
type limit struct{ runes, bytes int }

// Message length limits from each service's documentation (by their own counting), with headroom where the whole request is limited.
var textLimits = map[string]limit{
	"wecom":    {bytes: 2048},  // bytes
	"dingtalk": {bytes: 18000}, // bytes (20000 for the whole message)
	"feishu":   {bytes: 18000}, // bytes (20KB for the whole request)
}

func (l limit) fits(s string) bool {
	return (l.bytes == 0 || len(s) <= l.bytes) && (l.runes == 0 || utf8.RuneCountInString(s) <= l.runes)
}

// fit shrinks s to within that channel type's limit.
func fit(kind, s string) string { return fitTo(textLimits[kind], s) }

// fitTo drops whole lines from the end first, then adds a note line; a single overlong line is truncated directly.
func fitTo(l limit, s string) string {
	if l == (limit{}) || l.fits(s) {
		return s
	}
	lines := strings.Split(s, "\n")
	for n := len(lines) - 1; n >= 1; n-- {
		c := strings.Join(lines[:n], "\n") + fmt.Sprintf("\n…(%d lines truncated; see the console for the full content)", len(lines)-n)
		if l.fits(c) {
			return c
		}
	}
	return cutTo(l, s)
}

// cutTo keeps as long a prefix as fits (without splitting a UTF-8 character), ending with "...".
func cutTo(l limit, s string) string {
	r := []rune(s)
	lo, hi := 0, len(r)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if l.fits(string(r[:mid]) + "…") {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	if lo == 0 && !l.fits("…") {
		return ""
	}
	return string(r[:lo]) + "…"
}

// ---- stripping credentials ----

var (
	urlInText = regexp.MustCompile(`https?://[^\s"'<>]+`)
	botToken  = regexp.MustCompile(`bot[0-9]+:[A-Za-z0-9_-]+`)
)

// redactURL keeps only scheme and host: a Webhook token lives in the path or query.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(url)"
	}
	s := u.Scheme + "://" + u.Host
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		s += "/…"
	}
	return s
}

// scrub strips addresses, bot tokens, and known secrets from error text and caps its length, after which it may be shown or logged.
func scrub(s string, secrets ...string) string {
	s = urlInText.ReplaceAllStringFunc(s, redactURL)
	s = botToken.ReplaceAllString(s, "bot***")
	for _, sec := range secrets {
		if len(sec) >= 4 {
			s = strings.ReplaceAll(s, sec, "***")
		}
	}
	if len(s) > 300 {
		s = string([]rune(s[:300]))
		s = strings.ToValidUTF8(s, "") + "…"
	}
	return s
}

// noRedirect: a Webhook must not be redirected, or the message and signature could end up at an unexpected host.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
