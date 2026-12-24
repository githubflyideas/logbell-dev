package web

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/githubflyideas/logbell/internal/store"
)

// Alert handling API: acknowledgement (ack) and maintenance windows / mutes. Viewing needs viewer, operating needs operator
// (the protect middleware decides by method); all writes go to the audit log automatically.

// handling returns the currently active acks and unfinished maintenance windows; the UI shows banners and markers from this.
func (s *Server) handling(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	writeJSON(w, map[string]any{"acks": s.Store.Acks(now), "mutes": s.Store.Mutes(now)})
}

// ackUntil resolves the silence expiry shared by single and batch ack:
// silence_minutes, hours, or an explicit until; none given means no silence
// (the default: all current cards of the same rule+key are covered, with no
// silence for later firings). A permanent ack has
// no expiry, so the silence fields are ignored for it. The second return is
// a user-facing validation error, empty when the input is fine.
func ackUntil(now time.Time, silenceMinutes, hours float64, until time.Time, permanent bool) (time.Time, string) {
	if silenceMinutes < 0 {
		return time.Time{}, "the silence duration must not be negative; use 0 or omit it for no silence"
	}
	if permanent {
		return time.Time{}, ""
	}
	if until.IsZero() && silenceMinutes > 0 {
		if silenceMinutes > 60*24*90 {
			return time.Time{}, "silence lasts at most 90 days; for longer choose to stop notifying this type, or disable the rule"
		}
		until = now.Add(time.Duration(silenceMinutes * float64(time.Minute)))
	}
	if until.IsZero() && hours > 0 {
		if hours > 24*90 {
			return time.Time{}, "an acknowledgement lasts at most 90 days; for longer choose to stop notifying this type, or disable the rule"
		}
		until = now.Add(time.Duration(hours * float64(time.Hour)))
	}
	return until, ""
}

// ackAlert acknowledges one event: {rule, key, comment?, silence_minutes? | hours? | until?, permanent?, since?}.
// By default the ack covers every current card of the same rule+key at or before
// since and later firings still notify; silence_minutes>0 (or hours/until)
// explicitly holds repeat notifications for that long; permanent:true holds
// every firing until manually unacked (recovery does not clear it).
// since is the latest card time the ack should cover; omitted means the most
// recent alert of the event.
func (s *Server) ackAlert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Rule           string    `json:"rule"`
		Key            string    `json:"key"`
		Comment        string    `json:"comment"`
		SilenceMinutes float64   `json:"silence_minutes"`
		Hours          float64   `json:"hours"`
		Until          time.Time `json:"until"`
		Permanent      bool      `json:"permanent"`
		Since          time.Time `json:"since"`
	}
	if !decode(w, r, &req) {
		return
	}
	now := time.Now()
	until, errMsg := ackUntil(now, req.SilenceMinutes, req.Hours, req.Until, req.Permanent)
	if errMsg != "" {
		httpErr(w, errMsg)
		return
	}
	ack, err := s.Store.AckAlertAt(req.Rule, req.Key, sessionOf(r).User, req.Comment, until, now, req.Permanent, req.Since)
	if err != nil {
		httpErr(w, err.Error())
		return
	}
	writeJSON(w, ack)
}

// maxBatchAckItems caps one batch ack request; the UI selects from one page of
// alerts, so anything larger is a script error, not a real selection.
const maxBatchAckItems = 500

// ackAlertBatch acknowledges many events at once:
// {items:[{rule, key, since?}], comment?, silence_minutes? | hours? | until?, permanent?}.
// Like the single ack it defaults to no silence; duplicate rule+key items are
// merged, keeping the latest since (an omitted since means the most recent
// alert, so it wins over any explicit earlier one). Items without rule/key are skipped and
// the returned count says how many events were actually acknowledged.
func (s *Server) ackAlertBatch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Items []struct {
			Rule  string    `json:"rule"`
			Key   string    `json:"key"`
			Since time.Time `json:"since"`
		} `json:"items"`
		Comment        string    `json:"comment"`
		SilenceMinutes float64   `json:"silence_minutes"`
		Hours          float64   `json:"hours"`
		Until          time.Time `json:"until"`
		Permanent      bool      `json:"permanent"`
	}
	if !decode(w, r, &req) {
		return
	}
	if len(req.Items) == 0 {
		httpErr(w, "select at least one alert to acknowledge")
		return
	}
	if len(req.Items) > maxBatchAckItems {
		httpErr(w, "at most 500 alerts can be acknowledged at once; acknowledge in batches")
		return
	}
	now := time.Now()
	until, errMsg := ackUntil(now, req.SilenceMinutes, req.Hours, req.Until, req.Permanent)
	if errMsg != "" {
		httpErr(w, errMsg)
		return
	}
	type rk struct{ rule, key string }
	merged := map[rk]time.Time{}
	var order []rk
	for _, it := range req.Items {
		k := rk{strings.TrimSpace(it.Rule), strings.TrimSpace(it.Key)}
		if k.rule == "" || k.key == "" {
			continue
		}
		if prev, ok := merged[k]; !ok {
			merged[k] = it.Since
			order = append(order, k)
		} else if prev.IsZero() || it.Since.IsZero() {
			merged[k] = time.Time{} // omitted since covers up to the most recent alert
		} else if it.Since.After(prev) {
			merged[k] = it.Since
		}
	}
	if len(order) == 0 {
		httpErr(w, "no valid alert items")
		return
	}
	by := sessionOf(r).User
	acks := make([]store.Ack, 0, len(order))
	for _, k := range order {
		a, err := s.Store.AckAlertAt(k.rule, k.key, by, req.Comment, until, now, req.Permanent, merged[k])
		if err != nil {
			httpErr(w, err.Error())
			return
		}
		acks = append(acks, a)
	}
	writeJSON(w, map[string]any{"ok": true, "count": len(acks), "acks": acks})
}

func (s *Server) unackAlert(w http.ResponseWriter, r *http.Request) {
	rule, key := r.URL.Query().Get("rule"), r.URL.Query().Get("key")
	if rule == "" || key == "" {
		httpErr(w, "cancelling an acknowledgement requires the rule and key parameters")
		return
	}
	writeJSON(w, map[string]bool{"ok": s.Store.Unack(rule, key)})
}

// createMute creates a maintenance window: {rule?, host?, all?, starts_at?, ends_at?, duration_minutes?, reason?}.
// duration_minutes is computed from the server clock, so a browser clock behind the server cannot make the window end before it starts.
// To mute all rules and all devices, all:true must be written explicitly; leaving both rule and host empty (including whitespace only) without all is rejected --
// an empty variable in a script must not quietly become "mute everything". Overly long windows return warnings but are not blocked.
func (s *Server) createMute(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Rule            string    `json:"rule"`
		Host            string    `json:"host"`
		All             bool      `json:"all"` // explicitly mute all rules and all devices
		StartsAt        time.Time `json:"starts_at"`
		EndsAt          time.Time `json:"ends_at"`
		DurationMinutes int       `json:"duration_minutes"`
		Reason          string    `json:"reason"`
	}
	if !decode(w, r, &req) {
		return
	}
	req.Rule, req.Host = strings.TrimSpace(req.Rule), strings.TrimSpace(req.Host)
	switch {
	case req.All && (req.Rule != "" || req.Host != ""):
		httpErr(w, "all:true suppresses everything and cannot be combined with rule or host")
		return
	case !req.All && req.Rule == "" && req.Host == "":
		httpErr(w, "no rule or device to suppress was given. To suppress all rules on all devices, state all:true explicitly")
		return
	}
	now := time.Now()
	if req.DurationMinutes > 0 {
		start := req.StartsAt
		if start.IsZero() {
			start = now
		}
		req.StartsAt, req.EndsAt = start, start.Add(time.Duration(req.DurationMinutes)*time.Minute)
	}
	if req.EndsAt.IsZero() {
		httpErr(w, "a maintenance window requires ends_at (end time) or duration_minutes; the console offers shortcuts such as 1 hour, 4 hours and tonight")
		return
	}
	m, warns, err := s.Store.CreateMute(store.Mute{
		Rule: req.Rule, Host: req.Host, StartsAt: req.StartsAt, EndsAt: req.EndsAt,
		Reason: req.Reason, CreatedBy: sessionOf(r).User,
	}, now)
	if err != nil {
		httpErr(w, err.Error())
		return
	}
	writeJSON(w, map[string]any{"mute": m, "warnings": warns})
}

func (s *Server) deleteMute(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	if err != nil || id <= 0 {
		httpErr(w, "deleting a maintenance window requires the id parameter")
		return
	}
	writeJSON(w, map[string]bool{"ok": s.Store.DeleteMute(id)})
}
