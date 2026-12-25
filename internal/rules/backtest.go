package rules

import (
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// BacktestResult is the result of backtesting one rule against historical logs.
type BacktestResult struct {
	Name      string     `json:"name"`
	Matched   int        `json:"matched"`              // Number of log lines matching the conditions
	Alerts    int        `json:"alerts"`               // Number of alerts that would fire (accounting for count/window/cooldown/grouping/ratio)
	FirstFire *time.Time `json:"first_fire,omitempty"` // Time it would first fire
	LastFire  *time.Time `json:"last_fire,omitempty"`
	Samples   []string   `json:"samples,omitempty"` // Original text of matching samples (at most 3)
}

// Backtester replays historical logs through a dry-run engine: it does not touch live engine state, send notifications, or write audit records.
// Rules passed in are always backtested as enabled (so draft rules can be previewed before saving).
type Backtester struct {
	eng     *Engine
	rules   []Rule
	results map[string]*BacktestResult
	order   []string
}

func NewBacktester(rs []Rule) (*Backtester, error) {
	cp := append([]Rule(nil), rs...)
	for i := range cp {
		cp[i].Enabled = true
	}
	if err := Validate(cp); err != nil {
		return nil, err
	}
	eng := NewEngine()
	if err := eng.Load(cp); err != nil {
		return nil, err
	}
	b := &Backtester{eng: eng, rules: cp, results: map[string]*BacktestResult{}}
	for _, r := range cp {
		b.results[r.Name] = &BacktestResult{Name: r.Name}
		b.order = append(b.order, r.Name)
	}
	return b, nil
}

// Feed supplies one historical log line (in ascending received-time order; window/cooldown semantics match the live engine).
func (b *Backtester) Feed(m syslog.Message) {
	dropped := b.eng.ShouldDrop(m)
	folded := syslog.Fold(m.Raw)
	for i := range b.rules {
		r := &b.rules[i]
		if dropped && r.Mode != "drop" {
			continue
		}
		if r.hitFolded(&m, folded) {
			res := b.results[r.Name]
			res.Matched++
			if len(res.Samples) < 3 {
				res.Samples = append(res.Samples, m.Raw)
			}
		}
	}
	if dropped {
		return
	}
	for _, a := range b.eng.Process(m) {
		res := b.results[a.Rule]
		if res == nil {
			continue
		}
		res.Alerts++
		t := a.Time
		if res.FirstFire == nil {
			res.FirstFire = &t
		}
		res.LastFire = &t
	}
}

// Results returns results in the order the rules were passed in.
func (b *Backtester) Results() []BacktestResult {
	out := make([]BacktestResult, 0, len(b.order))
	for _, name := range b.order {
		out = append(out, *b.results[name])
	}
	return out
}
