package web

import (
	"context"
	"net/http"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/syslog"
)

const (
	previewMaxScan = 100000
	previewBudget  = 3 * time.Second // per attempt: someone is waiting for the answer after every change
)

// Preview says what a rule would do, before it is saved.
type Preview struct {
	Hours     int       `json:"hours"`   // how far back the logs were checked
	Partial   bool      `json:"partial"` // even that was too much; only a part was checked
	Matched   int       `json:"matched"`
	Alerts    int       `json:"alerts"`
	Samples   []string  `json:"samples"`
	Often     bool      `json:"often"`                // more alerts than anyone reads
	Calmer    *Calmer   `json:"calmer,omitempty"`     // a cooldown that makes a real difference then
	CoveredBy []Covered `json:"covered_by,omitempty"` // saved rules that already do the same
	NoChannel bool      `json:"no_channel"`           // nothing is sent anywhere, whatever the rule says
}

// Calmer is a longer cooldown and the number of alerts it would have left.
type Calmer struct {
	Cooldown rules.Duration `json:"cooldown"`
	Alerts   int            `json:"alerts"`
}

// Covered names a saved rule that already raises the same alerts.
type Covered struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// previewRule answers what someone new to rules cannot know: how often this one would have fired lately, whether another
// rule does the same already, and whether anyone would hear of it. It changes nothing, and the page asks again after
// every change, so it is not audited.
func (s *Server) previewRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Rule    rules.Rule `json:"rule"`
		Editing string     `json:"editing"` // the saved rule that this one replaces
	}
	if !decode(w, r, &req) {
		return
	}
	cfg := s.Settings.Get()
	p := Preview{NoChannel: true}
	for _, t := range cfg.Notify {
		p.NoChannel = p.NoChannel && !t.Enabled
	}
	draft, calmer := req.Rule, req.Rule
	draft.Name, calmer.Name = "draft", "calmer"
	for _, c := range []time.Duration{time.Hour, 30 * time.Minute} {
		if time.Duration(draft.Cooldown) < c {
			calmer.Cooldown = rules.Duration(c)
		}
	}
	for _, p.Hours = range []int{24, 1} {
		p.Calmer = nil
		bt, err := rules.NewBacktester([]rules.Rule{draft, calmer})
		if err != nil {
			httpErr(w, err.Error())
			return
		}
		if p.Partial, err = s.replay(r.Context(), bt, p.Hours); err != nil {
			if r.Context().Err() == nil {
				jsonErr(w, http.StatusInternalServerError, ErrInternal, "cannot read the stored logs: "+err.Error())
			}
			return
		}
		res := bt.Results()
		p.Matched, p.Alerts, p.Samples = res[0].Matched, res[0].Alerts, append([]string{}, res[0].Samples...)
		if p.Often = p.Alerts > max(p.Hours, 10); p.Often && res[1].Alerts*2 <= p.Alerts {
			p.Calmer = &Calmer{Cooldown: calmer.Cooldown, Alerts: res[1].Alerts}
		}
		if !p.Partial {
			break
		}
	}
	for _, x := range cfg.Rules {
		if x.Name != req.Editing && rules.Covers(x, req.Rule) {
			p.CoveredBy = append(p.CoveredBy, Covered{x.Name, x.Enabled})
		}
	}
	writeJSON(w, p)
}

// replay feeds the logs of the last hours to bt and reports whether there were too many of them.
func (s *Server) replay(ctx context.Context, bt *rules.Backtester, hours int) (partial bool, err error) {
	now := time.Now()
	deadline, n, late := now.Add(previewBudget), 0, false
	_, more, err := s.Store.ScanLogs(ctx, now.Add(-time.Duration(hours)*time.Hour), now, previewMaxScan, func(m syslog.Message) bool {
		bt.Feed(m)
		n++
		late = n%1000 == 0 && time.Now().After(deadline)
		return !late
	})
	return more || late, err
}
