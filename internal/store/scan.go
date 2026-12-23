package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// ScanLogs streams history logs in [from, to) in ascending receive time, calling back per entry without loading a whole batch into memory.
// At most limit entries are scanned; if more remain in range, truncated is true (the caller must honestly report incomplete results).
// The callback returning false stops early (also counted as truncated).
func (s *Store) ScanLogs(ctx context.Context, from, to time.Time, limit int, fn func(syslog.Message) bool) (scanned int, truncated bool, err error) {
	if limit <= 0 {
		limit = 1
	}
	for _, sh := range s.shardsAsc(from.UnixMilli(), to.UnixMilli()) {
		n, trunc, err := scanShard(ctx, sh.db, from, to, limit-scanned, fn)
		scanned += n
		if err != nil || trunc {
			return scanned, trunc, err
		}
		if scanned >= limit {
			// exactly filled: truncated only if later shards still hold logs
			for _, nx := range s.shardsAsc(from.UnixMilli(), to.UnixMilli()) {
				if nx.day > sh.day {
					var more bool
					if err := nx.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM logs WHERE ts >= ? AND ts < ?)`, from.UnixMilli(), to.UnixMilli()).Scan(&more); err != nil {
						return scanned, false, err
					}
					if more {
						return scanned, true, nil
					}
				}
			}
			return scanned, false, nil
		}
	}
	return scanned, false, nil
}

// scanShard scans one DB in ascending time, at most limit entries.
func scanShard(ctx context.Context, db *sql.DB, from, to time.Time, limit int, fn func(syslog.Message) bool) (scanned int, truncated bool, err error) {
	rows, err := db.QueryContext(ctx, `SELECT ts,dev_ts,source,input,host,severity,vendor,module,mnemonic,message,raw,fields,events,known
		FROM logs WHERE ts >= ? AND ts < ? ORDER BY ts, id LIMIT ?`,
		from.UnixMilli(), to.UnixMilli(), limit+1)
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()
	for rows.Next() {
		if scanned >= limit {
			return scanned, true, nil
		}
		var m syslog.Message
		var ts, dts int64
		var fields, events string
		if err := rows.Scan(&ts, &dts, &m.Source, &m.Input, &m.Host, &m.Severity, &m.Vendor, &m.Module,
			&m.Mnemonic, &m.Message, &m.Raw, &fields, &events, &m.Known); err != nil {
			return scanned, false, err
		}
		m.Received, m.Time = time.UnixMilli(ts), time.UnixMilli(dts)
		if m.Severity >= 0 && m.Severity < len(syslog.Severity) {
			m.Level = syslog.Severity[m.Severity]
		}
		if fields != "" {
			_ = json.Unmarshal([]byte(fields), &m.Fields) // written by json.Marshal; a damaged value loses only the parsed fields, never the raw line
		}
		if e := strings.Trim(events, ","); e != "" {
			m.Events = strings.Split(e, ",")
		}
		m.SetLight()
		scanned++
		if !fn(m) {
			return scanned, true, nil
		}
	}
	return scanned, false, rows.Err()
}
