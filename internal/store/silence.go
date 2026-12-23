package store

import (
	"fmt"
	"sort"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

// Source silence notes are opt-in only and off by default: nothing is
// monitored until an operator picks a fixed threshold for a source in the UI.
// There is no automatic rhythm learning and no built-in default threshold.
// When a chosen threshold passes with no sign of life, one ordinary info
// record is kept in the console (and one more on recovery); these records
// are never pushed to notification channels.
// State lives in one small table (one row per source); the source list itself aggregates from the logs table, with no separate write path maintained.

const silenceSchema = `
CREATE TABLE IF NOT EXISTS source_state (
	source        TEXT PRIMARY KEY,
	threshold_min INTEGER NOT NULL DEFAULT 0, -- 0 or -1 = off (default), >0 = fixed minutes chosen by the operator
	alerted_at    INTEGER NOT NULL DEFAULT 0
);
`

const silenceWindowDay = 24 * time.Hour

type SourceInfo struct {
	Source       string    `json:"source"`
	Host         string    `json:"host,omitempty"`
	Count24h     int64     `json:"count_24h"`
	LastSeen     time.Time `json:"last_seen"`
	ThresholdMin int       `json:"threshold_min"` // 0 or -1 off (default) / >0 fixed minutes chosen by the operator
	EffectiveMin int       `json:"effective_min"` // effective threshold (minutes); 0 means not monitored
	Silent       bool      `json:"silent"`
}

// Sources lists sources seen in the last 7 days with their silence state.
func (s *Store) Sources(now time.Time) []SourceInfo {
	type agg struct {
		count24 int64
		last    int64
		host    string
		hostAt  int64
	}
	c24 := now.Add(-silenceWindowDay).UnixMilli()
	by := map[string]*agg{}
	for _, sh := range s.shardsFor(now.AddDate(0, 0, -7).UnixMilli(), 0, 0) {
		rows, err := sh.db.Query(`
			SELECT l.source,
				(SELECT host FROM logs WHERE source=l.source AND host<>'' ORDER BY ts DESC LIMIT 1),
				(SELECT ts FROM logs WHERE source=l.source AND host<>'' ORDER BY ts DESC LIMIT 1),
				SUM(CASE WHEN l.ts>=? THEN 1 ELSE 0 END),
				MAX(l.ts)
			FROM logs l WHERE l.ts>=? GROUP BY l.source`,
			c24, now.AddDate(0, 0, -7).UnixMilli())
		if err != nil {
			s.note("count log sources", err)
			return nil
		}
		for rows.Next() {
			var src string
			var host *string
			var hostAt *int64
			var cnt, last int64
			if err := rows.Scan(&src, &host, &hostAt, &cnt, &last); err != nil {
				s.note("count log sources", err)
				continue
			}
			a := by[src]
			if a == nil {
				a = &agg{}
				by[src] = a
			}
			a.count24 += cnt
			if last > a.last {
				a.last = last
			}
			if host != nil && hostAt != nil && *hostAt >= a.hostAt {
				a.host, a.hostAt = *host, *hostAt
			}
		}
		s.note("count log sources", rows.Err())
		rows.Close()
	}
	out := []SourceInfo{} // an empty list, not null, when no source sent anything in the window
	for src, a := range by {
		var th int
		var alerted int64
		s.scanNote("read source silence state", s.db.QueryRow(`SELECT COALESCE(threshold_min,0), COALESCE(alerted_at,0) FROM source_state WHERE source=?`, src), &th, &alerted)
		info := SourceInfo{Source: src, Host: a.host, Count24h: a.count24, LastSeen: time.UnixMilli(a.last), ThresholdMin: th}
		info.EffectiveMin = effectiveThreshold(th)
		info.Silent = alerted > 0 && info.EffectiveMin > 0
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].LastSeen.After(out[j].LastSeen) || out[i].LastSeen.Equal(out[j].LastSeen) && out[i].Source < out[j].Source
	})
	if len(out) > 500 {
		out = out[:500]
	}
	return out
}

// effectiveThreshold is the operator-chosen threshold in minutes; 0 means
// not monitored. There is no automatic mode: 0 and -1 both mean off.
func effectiveThreshold(thresholdMin int) int {
	if thresholdMin > 0 {
		return thresholdMin
	}
	return 0
}

// SetSourceThreshold sets a source silence threshold: 0 or -1 off (the
// default), >0 fixed minutes chosen by the operator to opt in.
func (s *Store) SetSourceThreshold(source string, minutes int) error {
	if source == "" || minutes < -1 || minutes > 7*24*60 {
		return fmt.Errorf("threshold_min must be 0 or -1 (off, default) or 1..10080 minutes (enabled manually)")
	}
	_, err := s.db.Exec(`INSERT INTO source_state(source,threshold_min) VALUES(?,?)
		ON CONFLICT(source) DO UPDATE SET threshold_min=excluded.threshold_min`, source, minutes)
	return err
}

// SilenceCheck runs one silence/recovery check for sources an operator
// opted in, returning ordinary info records to keep (silence noted once per
// source, recovery once). Sources that were never opted in produce nothing,
// and a stale alerted marker left by an older version is cleared silently.
func (s *Store) SilenceCheck(now time.Time) []rules.Alert {
	var out []rules.Alert
	for _, src := range s.Sources(now) {
		var alerted int64
		s.scanNote("read source silence state", s.db.QueryRow(`SELECT alerted_at FROM source_state WHERE source=?`, src.Source), &alerted)
		if src.EffectiveMin == 0 {
			if alerted > 0 {
				s.execNote("clear source silence mark", `UPDATE source_state SET alerted_at=0 WHERE source=?`, src.Source)
			}
			continue
		}
		if alerted > 0 && src.LastSeen.UnixMilli() > alerted {
			s.execNote("clear source silence mark", `UPDATE source_state SET alerted_at=0 WHERE source=?`, src.Source)
			out = append(out, rules.Alert{
				Time: now, Rule: "Source silent", Key: src.Source, Count: 1, Window: "-",
				Level: "info", Severity: "info", Source: "silence", Recovered: true, NoNotify: true,
				Host: src.Host, Addr: src.Source,
				Message: fmt.Sprintf("source %s is sending logs again", displaySource(src)),
				Text:    fmt.Sprintf("source %s is sending logs again (received after the last silence notice)", displaySource(src)),
			})
			continue
		}
		if alerted > 0 {
			continue
		}
		silentFor := now.Sub(src.LastSeen)
		if silentFor > time.Duration(src.EffectiveMin)*time.Minute {
			s.execNote("write source silence mark", `INSERT INTO source_state(source,alerted_at) VALUES(?,?)
				ON CONFLICT(source) DO UPDATE SET alerted_at=excluded.alerted_at`, src.Source, now.UnixMilli())
			out = append(out, rules.Alert{
				Time: now, Rule: "Source silent", Key: src.Source, Count: 1, Window: "-",
				Level: "info", Severity: "info", Source: "silence", NoNotify: true,
				Host: src.Host, Addr: src.Source,
				Message: fmt.Sprintf("source %s has sent no log for %s", displaySource(src), silentFor.Round(time.Minute)),
				Text: fmt.Sprintf("source %s has sent no log for %s (%d entries in the last 24 hours, manual silence threshold %d minutes)",
					displaySource(src), silentFor.Round(time.Minute), src.Count24h, src.EffectiveMin),
			})
		}
	}
	return out
}

func displaySource(src SourceInfo) string {
	if src.Host != "" && src.Host != src.Source {
		return src.Host + " (" + src.Source + ")"
	}
	return src.Source
}
