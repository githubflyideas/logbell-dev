package store

// Logs are sharded by week: one file logs/YYYY/MM/YYYY-MM-DD.db per UTC calendar week (7 days from Monday 00:00);
// the file name is that week's Monday date, year/month directories follow the Monday, and inside are the week's logs, full-text index and event table.
// The main DB logbell.db holds alerts, settings data, and logs left by old versions (kept as-is as a "history shard", queried and cleaned as usual).
//
// Why shard: expiring old data = deleting whole files (instant, no DB lock); each file is bounded, so day 500 is as fast as day 1;
// one corrupt file loses only a week; backups can copy only the newest weeks. "Week" is the compromise: fewer files open than daily (daily report, source stats and backtest touch at most 2 at once),
// finer cleanup and emergency disk-reclaim granularity than monthly (at most 6 extra days kept after expiry).
//
// Log ids increase globally, never repeating across days or restarts: allocated centrally by the writer goroutine. Queries merge shards by descending id; paging BeforeID is unaffected.

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"
)

type shard struct {
	day  string // YYYY-MM-DD (UTC); empty means old logs in the main DB
	path string
	db   *sql.DB

	// the following are guarded by Store.shMu
	minID, maxID int64 // all zero when there are no logs
	minTS, maxTS int64
}

var shardName = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})\.db$`)

func shardDSN(path string) string {
	return "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(10000)&_pragma=cache_size(-16384)&_pragma=temp_store(MEMORY)&_pragma=wal_autocheckpoint(4000)"
}

// dayBounds returns the [start, end) milliseconds of the week starting at a given UTC Monday.
func dayBounds(day string) (int64, int64) {
	t, err := time.Parse("2006-01-02", day)
	if err != nil {
		return 0, 0
	}
	return t.UnixMilli(), t.AddDate(0, 0, 7).UnixMilli()
}

// dayOf returns the Monday date of the UTC calendar week containing a time, i.e. the shard name.
func dayOf(ms int64) string {
	t := time.UnixMilli(ms).UTC()
	return t.AddDate(0, 0, -((int(t.Weekday()) + 6) % 7)).Format("2006-01-02")
}

// shardPath is the file path of one week's shard: logs/<year>/<month>/<Monday date>.db.
func (s *Store) shardPath(day string) string {
	return filepath.Join(s.shDir, day[:4], day[5:7], day+".db")
}

// openShardDB opens (creating if needed) one shard file.
func openShardDB(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", shardDSN(path))
	if err != nil {
		return nil, err
	}
	// Many shards, so each keeps few connections and idle ones are released quickly (old days are almost never queried).
	db.SetMaxOpenConns(3)
	db.SetMaxIdleConns(1)
	db.SetConnMaxIdleTime(30 * time.Second)
	if _, err := db.Exec(logSchema); err != nil {
		return nil, errors.Join(fmt.Errorf("cannot initialize database shard %s: %w", filepath.Base(path), err), db.Close())
	}
	// Backfill the matches column on shards written before it existed (a fresh
	// shard already has it from logSchema; duplicate column is a no-op).
	if err := addColumn(db, `ALTER TABLE logs ADD COLUMN matches TEXT`); err != nil {
		return nil, errors.Join(fmt.Errorf("cannot migrate database shard %s: %w", filepath.Base(path), err), db.Close())
	}
	if _, err := db.Exec(`INSERT INTO logs_fts(logs_fts, rank) VALUES('automerge', 16)`); err != nil {
		return nil, errors.Join(fmt.Errorf("cannot set the full-text index merge policy: %w", err), db.Close())
	}
	if err := chmodOwnerOnly(path); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return db, nil
}

func (sh *shard) stats() error {
	var a, b, c, d sql.NullInt64
	if err := sh.db.QueryRow(`SELECT MIN(id), MAX(id), MIN(ts), MAX(ts) FROM logs`).Scan(&a, &b, &c, &d); err != nil {
		return err
	}
	sh.minID, sh.maxID, sh.minTS, sh.maxTS = a.Int64, b.Int64, c.Int64, d.Int64
	return nil
}

// loadShards registers, at Open, the old logs in the main DB and every shard under logs/, and computes the next log id.
func (s *Store) loadShards(dir string) error {
	s.shDir = filepath.Join(dir, "logs")
	if err := os.MkdirAll(s.shDir, 0o700); err != nil {
		return err
	}
	legacy := &shard{path: filepath.Join(dir, "logbell.db"), db: s.db}
	if err := legacy.stats(); err != nil {
		return fmt.Errorf("cannot read the range of old logs: %w", err)
	}
	s.shards = nil
	if legacy.maxID > 0 {
		s.shards = append(s.shards, legacy)
	}
	err := filepath.WalkDir(s.shDir, func(p string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		m := shardName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil
		}
		db, err := openShardDB(p)
		if err != nil {
			return err
		}
		sh := &shard{day: m[1], path: p, db: db}
		if err := sh.stats(); err != nil {
			return errors.Join(fmt.Errorf("cannot read database shard %s: %w", e.Name(), err), db.Close())
		}
		s.shards = append(s.shards, sh)
		return nil
	})
	if err != nil {
		return err
	}
	s.sortShards()
	for _, sh := range s.shards {
		if sh.maxID > s.nextID {
			s.nextID = sh.maxID
		}
	}
	return nil
}

// sortShards: old logs first, then ascending by date. The caller holds the shMu write lock (or is not yet concurrent).
func (s *Store) sortShards() {
	sort.SliceStable(s.shards, func(i, j int) bool { return s.shards[i].day < s.shards[j].day })
}

// shardForDay returns the shard for a day, creating it if absent. Called only by the writer goroutine.
func (s *Store) shardForDay(day string) (*shard, error) {
	s.shMu.RLock()
	for _, sh := range s.shards {
		if sh.day == day {
			s.shMu.RUnlock()
			return sh, nil
		}
	}
	s.shMu.RUnlock()
	p := s.shardPath(day)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, err
	}
	db, err := openShardDB(p)
	if err != nil {
		return nil, err
	}
	sh := &shard{day: day, path: p, db: db}
	s.shMu.Lock()
	s.shards = append(s.shards, sh)
	s.sortShards()
	s.shMu.Unlock()
	return sh, nil
}

// shardsFor returns shards that may hold logs in [from, to) with id below before, by descending maxID (newest first).
// from/to of 0 means unbounded; before <= 0 means unbounded.
func (s *Store) shardsFor(from, to, before int64) []*shard {
	s.shMu.RLock()
	defer s.shMu.RUnlock()
	var out []*shard
	for _, sh := range s.shards {
		if sh.maxID == 0 && sh.day == "" {
			continue
		}
		lo, hi := sh.minTS, sh.maxTS+1
		if sh.day != "" {
			// A shard range is computed by whole days from the file name: Received at write time always falls in that day, so range queries need not rely on written min/max values.
			lo, hi = dayBounds(sh.day)
		}
		if (to > 0 && lo >= to) || (from > 0 && hi <= from) {
			continue
		}
		if before > 0 && sh.minID != 0 && sh.minID >= before {
			continue
		}
		out = append(out, sh)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].maxID > out[j].maxID })
	return out
}

// shardMaxID reads a shard's maxID under the lock that guards it: the writer
// updates it via noteRange while queries run, so a bare read races.
func (s *Store) shardMaxID(sh *shard) int64 {
	s.shMu.RLock()
	defer s.shMu.RUnlock()
	return sh.maxID
}

// shardsAsc is like shardsFor but oldest to newest (for scanning).
func (s *Store) shardsAsc(from, to int64) []*shard {
	out := s.shardsFor(from, to, 0)
	sort.SliceStable(out, func(i, j int) bool { return out[i].day < out[j].day })
	return out
}

// noteRange updates a shard id/time range after a batch of logs is written successfully.
func (s *Store) noteRange(sh *shard, minID, maxID, minTS, maxTS int64) {
	s.shMu.Lock()
	if sh.minID == 0 || minID < sh.minID {
		sh.minID = minID
	}
	if maxID > sh.maxID {
		sh.maxID = maxID
	}
	if sh.minTS == 0 || minTS < sh.minTS {
		sh.minTS = minTS
	}
	if maxTS > sh.maxTS {
		sh.maxTS = maxTS
	}
	s.shMu.Unlock()
}

// closeShards closes all shards (the caller closes the main DB).
func (s *Store) closeShards() error {
	s.shMu.Lock()
	defer s.shMu.Unlock()
	var errs []error
	for _, sh := range s.shards {
		if sh.day != "" {
			errs = append(errs, sh.db.Close())
		}
	}
	return errors.Join(errs...)
}

// dropShardsBefore deletes shard files whose whole day is before cut (milliseconds), returning the number of days deleted.
func (s *Store) dropShardsBefore(cut int64) int {
	s.shMu.Lock()
	defer s.shMu.Unlock()
	var keep []*shard
	n := 0
	for _, sh := range s.shards {
		if sh.day != "" {
			if _, end := dayBounds(sh.day); end <= cut {
				s.note("close expired shard "+sh.day, sh.db.Close())
				for _, suf := range []string{"", "-wal", "-shm"} {
					// A file that stays behind keeps taking disk space past the retention period: say so.
					if err := os.Remove(sh.path + suf); err != nil && !errors.Is(err, fs.ErrNotExist) {
						s.note("delete expired shard "+sh.day, err)
					}
				}
				n++
				continue
			}
		}
		keep = append(keep, sh)
	}
	s.shards = keep
	if n > 0 { // remove month/year directories emptied by the deletion too
		for _, y := range readDirs(s.shDir) {
			for _, m := range readDirs(y) {
				_ = os.Remove(m) // failing when non-empty is exactly what is wanted
			}
			_ = os.Remove(y) // likewise

		}
	}
	return n
}

func readDirs(dir string) []string {
	ents, _ := os.ReadDir(dir) // only used to tidy empty directories; an unreadable one is simply left alone
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

// hasLogs reports whether any log has ever existed.
func (s *Store) hasLogs() bool {
	s.shMu.RLock()
	defer s.shMu.RUnlock()
	for _, sh := range s.shards {
		if sh.maxID > 0 {
			return true
		}
	}
	return false
}
