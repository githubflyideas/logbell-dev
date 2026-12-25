package web

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/githubflyideas/logbell/internal/correlate"
	"github.com/githubflyideas/logbell/internal/notify"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/store"
)

// maxWaiting is how many digests still being collected a list names; an outage of the whole network has one per device.
const maxWaiting = 100

// waitingPush is a notification that is still being collected.
type waitingPush struct {
	store.Push
	Since   time.Time `json:"since"`
	SendIn  int64     `json:"send_in_ms"` // from now on, so that the clock of the browser does not matter
	Ongoing bool      `json:"ongoing"`    // it follows an earlier one about the same thing
}

// listPushes lists the notifications sent, newest first, and on the first page those still being collected:
// from, to, q (words), host, rule, channel (name), state (ok, failed, sending), before (paging), limit; names=1 adds
// the devices, rules and channels there are to choose from.
func (s *Server) listPushes(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	from, ok1 := parseTime(v.Get("from"))
	to, ok2 := parseTime(v.Get("to"))
	if !ok1 || !ok2 {
		httpErr(w, "invalid time format; expected 2026-12-05T10:00")
		return
	}
	q := store.PushQuery{From: from, To: to, Text: v.Get("q"), Host: v.Get("host"), Rule: v.Get("rule"), Channel: v.Get("channel"), State: v.Get("state"),
		BeforeID: intParam(r, "before", 0), Limit: int(intParam(r, "limit", 50))}
	if q.State != "" && !slices.Contains(store.PushStates, q.State) {
		httpErr(w, "state must be one of: "+strings.Join(store.PushStates, ", "))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	items, err := s.Store.QueryPushes(ctx, q)
	if err != nil {
		queryFailed(w, err)
		return
	}
	for i := range items {
		items[i].Shorten()
		items[i].Group = groupName(items[i].Group)
	}
	resp := map[string]any{"items": items}
	if q.BeforeID == 0 {
		waiting := s.waiting(q, time.Now())
		resp["waiting_count"], resp["waiting"] = len(waiting), waiting[:min(maxWaiting, len(waiting))]
	}
	if v.Get("names") != "" {
		if resp["names"], err = s.Store.PushNames(ctx); err != nil {
			queryFailed(w, err)
			return
		}
	}
	writeJSON(w, resp)
}

// waiting lists the digests being collected that a query asks for.
func (s *Server) waiting(q store.PushQuery, now time.Time) []waitingPush {
	out := []waitingPush{}
	if s.Waiting == nil || q.State != "" && q.State != "sending" || !q.To.IsZero() && q.To.Before(now) {
		return out
	}
	var chans []store.PushChannel
	for _, t := range s.Settings.Get().Notify {
		if t.Enabled {
			chans = append(chans, store.PushChannel{N: len(chans), Name: t.Name, Type: t.Type, State: "waiting", Time: now})
		}
	}
	if q.Channel != "" && !slices.ContainsFunc(chans, func(c store.PushChannel) bool { return c.Name == q.Channel }) {
		return out
	}
	for _, d := range s.Waiting() {
		p := store.NewPush(d.Digest, chans, d.SendAt)
		if q.Host != "" && q.Host != p.Host && q.Host != p.Addr || q.Rule != "" && !slices.ContainsFunc(d.Parts, func(a rules.Alert) bool { return a.Rule == q.Rule }) || !waitingHas(d, p, q.Text) {
			continue
		}
		p.Shorten()
		p.Group = groupName(p.Group)
		out = append(out, waitingPush{Push: p, Since: d.Since, SendIn: max(0, d.SendAt.Sub(now).Milliseconds()), Ongoing: d.Ongoing})
	}
	return out
}

// groupName is the group of a digest without the NUL inside, which not every tool on the way passes on.
func groupName(g string) string { return strings.ReplaceAll(g, "\x00", " | ") }

// waitingHas reports whether every word of text is in a digest that is being collected.
func waitingHas(d correlate.Waiting, p store.Push, text string) bool {
	words := strings.Fields(strings.ToLower(text))
	if len(words) == 0 {
		return true
	}
	in := []string{p.Rule, p.Host, p.Addr, p.Merged, strings.Join(p.Targets, "\n")}
	for _, a := range d.Parts {
		in = append(append(in, a.Text, a.Message), a.Samples...)
	}
	all := strings.ToLower(strings.Join(in, "\n"))
	return !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(all, w) })
}

// getPush returns one notification with its messages.
func (s *Server) getPush(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		httpErr(w, "invalid notification id")
		return
	}
	s.writePush(w, r, id)
}

func (s *Server) writePush(w http.ResponseWriter, r *http.Request, id int64) {
	ps, err := s.Store.QueryPushes(r.Context(), store.PushQuery{ID: id})
	if err == nil && len(ps) == 0 {
		noPush(w)
		return
	}
	if err != nil {
		queryFailed(w, err)
		return
	}
	parts, err := s.Store.PushParts(id)
	if err != nil {
		queryFailed(w, err)
		return
	}
	ps[0].Group = groupName(ps[0].Group)
	texts := make([]string, 0, len(parts))
	for _, a := range parts {
		texts = append(texts, notify.Text(a))
	}
	writeJSON(w, struct {
		store.Push
		Texts []string `json:"texts"` // the messages as they were sent
	}{ps[0], texts})
}

func noPush(w http.ResponseWriter) {
	jsonErr(w, http.StatusNotFound, ErrNotFound, "no such notification; it may have been removed with the old logs")
}

// pushAlerts lists the alerts of one notification, newest first: push (its id) or waiting (the group of one that is
// still being collected), q (words), before (paging), limit.
func (s *Server) pushAlerts(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	q := store.AlertQuery{Text: v.Get("q"), BeforeID: intParam(r, "before", 0), Limit: int(intParam(r, "limit", 100))}
	if g := v.Get("waiting"); g != "" {
		q.IDs = []int64{}
		if s.Waiting != nil {
			for _, d := range s.Waiting() {
				if groupName(d.Group) == g {
					q.IDs = d.Rows
				}
			}
		}
	} else if q.Push = intParam(r, "push", 0); q.Push <= 0 {
		httpErr(w, "say which notification: push=<id>, or waiting=<group>")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	rows, err := s.Store.QueryAlerts(ctx, q)
	if err != nil {
		queryFailed(w, err)
		return
	}
	writeJSON(w, rows)
}

// resendPush sends a notification again to one of its channels that did not get it.
func (s *Server) resendPush(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID      int64 `json:"id"`
		Channel int   `json:"channel"` // its n in the notification
	}
	if !decode(w, r, &req) {
		return
	}
	if s.Resend == nil {
		noPush(w)
		return
	}
	switch err := s.Resend(req.ID, req.Channel); {
	case errors.Is(err, sql.ErrNoRows):
		noPush(w)
	case err != nil:
		httpErr(w, err.Error())
	default:
		s.writePush(w, r, req.ID)
	}
}
