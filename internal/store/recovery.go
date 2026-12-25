package store

import (
	"slices"
	"strings"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

// An incident remembers what went down (syslog.Message.Down). The log that says it is back closes the
// incident; without this, a port that recovered long ago would be listed as a problem until somebody closed
// it by hand. An incident about several things, such as three neighbours of one router, ends with the last.

// unknownFault stands for an occurrence that did not say what went down, so no log can say it is back.
const unknownFault = "?"

const (
	// quietClose is when an incident nothing can end by itself counts as over: a restart, a login, a changed configuration.
	quietClose = 24 * time.Hour
	// lostClose is the same for incidents that wait for a recovery. The log about it can be lost, and a port or device can be removed.
	lostClose = 7 * 24 * time.Hour
	// maxFaults limits what one incident remembers; beyond it the incident no longer recovers by itself.
	maxFaults = 1000
)

func addFaults(cur string, more []string) string {
	var set []string
	if cur != "" {
		set = strings.Split(cur, "\n")
	}
	if len(more) == 0 {
		more = []string{unknownFault}
	}
	for _, f := range more {
		if f = strings.ReplaceAll(f, "\n", " "); !slices.Contains(set, f) {
			set = append(set, f)
		}
	}
	if len(set) > maxFaults {
		set = []string{unknownFault}
	}
	return strings.Join(set, "\n")
}

// loadFaults fills the index from the incidents that were active when the program stopped.
func (s *Store) loadFaults() error {
	s.faults = map[string]map[int64]bool{}
	rows, err := s.db.Query(`SELECT id, faults FROM incidents WHERE state IN ('firing', 'acked') AND faults <> ''`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }() // read-only
	for rows.Next() {
		var id int64
		var faults string
		if err := rows.Scan(&id, &faults); err != nil {
			return err
		}
		s.rememberFaults(id, faults)
	}
	return rows.Err()
}

func (s *Store) rememberFaults(id int64, faults string) {
	s.faultMu.Lock()
	defer s.faultMu.Unlock()
	for f := range strings.SplitSeq(faults, "\n") {
		if f == unknownFault || f == "" {
			continue
		}
		if s.faults[f] == nil {
			s.faults[f] = map[int64]bool{}
		}
		s.faults[f][id] = true
	}
}

func (s *Store) forgetFaults(id int64) {
	s.faultMu.Lock()
	defer s.faultMu.Unlock()
	for f, ids := range s.faults {
		if delete(ids, id); len(ids) == 0 {
			delete(s.faults, f)
		}
	}
}

// waiting returns the active incidents that wait for the return of one of these.
func (s *Store) waiting(back []string) []int64 {
	s.faultMu.RLock()
	defer s.faultMu.RUnlock()
	var ids []int64
	for _, f := range back {
		for id := range s.faults[f] {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	slices.Sort(ids)
	return ids
}

// Recover notes that something is back, and returns the incidents that ended with it. It is called for every log that
// reports a recovery, so it costs nothing unless an incident waits for this one.
func (s *Store) Recover(back []string, at time.Time) []Incident {
	if len(back) == 0 {
		return nil
	}
	ids := s.waiting(back)
	if len(ids) == 0 {
		return nil
	}
	s.incMu.Lock()
	defer s.incMu.Unlock()
	var out []Incident
	for _, id := range ids {
		if in, ok := s.recoverOne(id, back, at); ok {
			out = append(out, in)
		}
	}
	return out
}

func (s *Store) recoverOne(id int64, back []string, at time.Time) (Incident, bool) {
	in, err := s.GetIncident(id)
	if err != nil {
		s.note("read incident", err)
		return in, false
	}
	if in.State == IncidentResolved { // closed by hand in the meantime
		s.forgetFaults(id)
		return in, false
	}
	left := slices.DeleteFunc(strings.Split(in.faults, "\n"), func(f string) bool { return slices.Contains(back, f) })
	if len(left) > 0 {
		if _, err := s.db.Exec(`UPDATE incidents SET faults = ?, version = version + 1 WHERE id = ?`, strings.Join(left, "\n"), id); err != nil {
			s.note("record partial recovery", err)
			return in, false
		}
		s.forgetFaults(id)
		s.rememberFaults(id, strings.Join(left, "\n"))
		return in, false
	}
	_, in.Silenced = s.ackFor(in.Rule, in.Key, at)
	if err := s.closeIncident(&in, max(ms(at), ms(in.FirstSeen)), ResolvedByRecovery); err != nil {
		s.note("close recovered incident", err)
		return in, false
	}
	return in, true
}

// closeIncident ends an active incident and any silence that was meant to last until its end. The caller holds incMu.
func (s *Store) closeIncident(in *Incident, atMs int64, by string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // a no-op after the commit
	if _, err := tx.Exec(`UPDATE incidents SET state = ?, version = version + 1, resolved_at_ms = ?, silence_until_ms = 0, faults = '', resolved_by = ?
		WHERE id = ? AND state IN ('firing', 'acked')`, string(IncidentResolved), atMs, by, in.ID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE alert_acks SET until = 0 WHERE rule = ? AND key = ? AND permanent = 0`, in.Rule, in.Key); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.forgetFaults(in.ID)
	at := unms(atMs)
	in.State, in.ResolvedAt, in.ResolvedBy = IncidentResolved, &at, by
	return nil
}

// CloseQuiet closes incidents nothing more was heard of. Those reported by a measurement
// (ports polled over SNMP, disk space) are left alone: it reports the recovery as well.
func (s *Store) CloseQuiet(now time.Time) int {
	s.incMu.Lock()
	defer s.incMu.Unlock()
	quiet := s.activeIncidents(`source IN ('', 'syslog', 'smart') AND silence_until_ms <= ?
		AND last_seen_ms < CASE WHEN faults IN ('', ?) THEN ? ELSE ? END LIMIT 1000`,
		ms(now), unknownFault, ms(now.Add(-quietClose)), ms(now.Add(-lostClose)))
	n := 0
	for i := range quiet {
		if err := s.closeIncident(&quiet[i], ms(quiet[i].LastSeen), ResolvedByQuiet); err != nil {
			s.note("close quiet incident", err)
			continue
		}
		n++
	}
	return n
}

func (s *Store) activeIncidents(where string, args ...any) []Incident {
	rows, err := s.db.Query(`SELECT `+incidentFields+` FROM incidents WHERE state IN ('firing', 'acked') AND `+where, args...)
	if err != nil {
		s.note("read open incidents", err)
		return nil
	}
	defer func() { _ = rows.Close() }() // read-only
	var out []Incident
	for rows.Next() {
		in, err := scanIncidentRow(rows)
		if err != nil {
			s.note("read open incidents", err)
			continue
		}
		out = append(out, in)
	}
	s.note("read open incidents", rows.Err())
	return out
}

// OpenOf lists the active incidents of a rule.
func (s *Store) OpenOf(rule string) []Incident { return s.activeIncidents(`rule = ?`, rule) }

// EndUnwatched closes the incident about something that is no longer monitored, for example a port that was paused.
func (s *Store) EndUnwatched(rule, key string, at time.Time) {
	s.incMu.Lock()
	defer s.incMu.Unlock()
	for _, in := range s.activeIncidents(`rule = ? AND group_key = ?`, rule, key) {
		s.note("close unwatched incident", s.closeIncident(&in, max(ms(at), ms(in.FirstSeen)), ResolvedByUnwatched))
	}
}

// overlayRecoveries marks the alerts whose incident has ended with a recovery or was closed by hand.
func (s *Store) overlayRecoveries(alerts []rules.Alert) {
	if len(alerts) == 0 {
		return
	}
	oldest := alerts[0].Time
	for _, a := range alerts {
		if a.Time.Before(oldest) {
			oldest = a.Time
		}
	}
	rows, err := s.db.Query(`SELECT rule, group_key, first_seen_ms, resolved_at_ms FROM incidents
		WHERE state = 'resolved' AND resolved_at_ms >= ? AND resolved_by NOT IN (?, ?)`, ms(oldest), ResolvedByQuiet, ResolvedByUnwatched)
	if err != nil {
		s.note("read ended incidents", err)
		return
	}
	defer func() { _ = rows.Close() }() // read-only
	type life struct{ from, to int64 }
	ended := map[string][]life{}
	for rows.Next() {
		var rule, key string
		var l life
		if err := rows.Scan(&rule, &key, &l.from, &l.to); err != nil {
			s.note("read ended incidents", err)
			return
		}
		ended[rule+"\x00"+key] = append(ended[rule+"\x00"+key], l)
	}
	s.note("read ended incidents", rows.Err())
	for i := range alerts {
		a := &alerts[i]
		if a.Recovered || a.Shadow || a.NoNotify {
			continue
		}
		at := ms(a.Time)
		for _, l := range ended[strings.TrimSpace(a.Rule)+"\x00"+strings.TrimSpace(a.Key)] {
			if l.from <= at && at <= l.to {
				t := unms(l.to)
				a.RecoveredAt = &t
				break
			}
		}
	}
}
