package correlate

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/githubflyideas/logbell/internal/rules"
)

const digestPendingSchema = `
CREATE TABLE IF NOT EXISTS digest_pending (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	group_key  TEXT    NOT NULL,
	alert_json TEXT    NOT NULL,
	created_ms INTEGER NOT NULL,
	alert_id   INTEGER NOT NULL DEFAULT 0 -- rules.Alert.StoreID; 0 in rows written before 3.8.0
);
CREATE INDEX IF NOT EXISTS idx_digest_pending_group
	ON digest_pending(group_key, id);
`

// AggregatorConfig tunes the pre-notification spatio-temporal digest valve.
// Setting GroupWait <= 0 disables batching and forwards every alert immediately.
type AggregatorConfig struct {
	GroupWait     time.Duration // initial wait to collect a burst before first send (default 15s)
	GroupInterval time.Duration // interval between follow-up digests while a storm continues (default 60s)
	PageSize      int           // max affected targets per notification page before auto-paginating (default 50; never truncates)
	MaxSamples    int           // max representative samples attached to a digest (default 10)
}

// DefaultAggregatorConfig returns production defaults for zero-flood alert digests.
func DefaultAggregatorConfig() AggregatorConfig {
	return AggregatorConfig{
		GroupWait:     15 * time.Second,
		GroupInterval: 60 * time.Second,
		PageSize:      50,
		MaxSamples:    10,
	}
}

func (c AggregatorConfig) normalized() AggregatorConfig {
	if c.GroupWait < 0 {
		c.GroupWait = 0
	}
	if c.GroupInterval <= 0 {
		c.GroupInterval = 60 * time.Second
	}
	if c.PageSize <= 0 {
		c.PageSize = 50
	}
	if c.MaxSamples <= 0 {
		c.MaxSamples = 10
	}
	return c
}

// AggregatorStats exposes live flood-reduction telemetry.
type AggregatorStats struct {
	Received       int64 `json:"received"`
	Emitted        int64 `json:"emitted"`
	Collapsed      int64 `json:"collapsed"`
	Recovered      int64 `json:"recovered"`
	Held           int64 `json:"held"` // silenced while waiting to be sent
	PersistErrors  int64 `json:"persist_errors"`
	PendingBuckets int   `json:"pending_buckets"`
}

// digestBucket collects the alerts of one group until its timer fires.
type digestBucket struct {
	items    []*digestItem // in order of arrival
	index    map[string]*digestItem
	maxRowID int64
	timer    *time.Timer
	due      time.Time // when the timer fires
	ongoing  bool      // something of this group was sent already
	upSent   bool      // a recovery was already sent on its own since the last digest
}

// digestItem is one rule and key within a bucket.
type digestItem struct {
	first   rules.Alert
	last    time.Time
	level   string // the most severe one
	sev     string
	n, hits int
	ups     int // recoveries
	rows    []int64
	back    bool // whether the last thing heard was a recovery
	samples []string
}

// outgoing is a digest on its way out; its pending rows, named by key, are deleted once it is sent.
type outgoing struct {
	key    string
	upTo   int64
	digest rules.Digest
}

// Waiting is a digest that is still being collected.
type Waiting struct {
	rules.Digest
	Since   time.Time // the first alert in it
	SendAt  time.Time
	Ongoing bool // it follows an earlier digest about the same thing
}

// Aggregator sits between alert evaluation and notification delivery, collapsing
// rapid bursts and multi-port device storms into concise, zero-truncation digests
// (automatically paginating very large target lists so mobile clients see every
// affected target). When backed by SQLite (NewDurableAggregator), pending alerts
// survive hard process crashes (kill -9 / OOM) and are flushed on restart.
//
// A recovery is sent at once when nothing of its group is waiting. What follows it, and
// the recovery of something whose alert is still waiting, goes into the digest, which
// then says so: a port that flaps for an hour is one line per digest, not a
// notification for every change, and the last state told is always the true one.
type Aggregator struct {
	cfg     AggregatorConfig
	db      *sql.DB
	emit    func(rules.Digest)
	OnError func(op string, err error) // optional error observer for SQLite persistence failures
	Hold    func(al *rules.Alert) bool // optional: whether an alert was silenced while it waited; it is then not sent
	mu      sync.Mutex
	buckets map[string]*digestBucket
	closed  bool

	out     []outgoing // decided under mu, sent in this order by whoever set sending
	sending bool
	sent    *sync.Cond // signalled when sending ends

	received      atomic.Int64
	emitted       atomic.Int64
	collapsed     atomic.Int64
	recovered     atomic.Int64
	held          atomic.Int64
	persistErrors atomic.Int64
}

// NewAggregator creates an in-memory spatio-temporal alert digest valve.
func NewAggregator(cfg AggregatorConfig, emit func(rules.Digest)) *Aggregator {
	a := &Aggregator{
		cfg:     cfg.normalized(),
		emit:    emit,
		buckets: make(map[string]*digestBucket),
	}
	a.sent = sync.NewCond(&a.mu)
	return a
}

// NewDurableAggregator creates a crash-safe digest valve backed by SQLite.
// Call RecoverPending() after startup to flush any buffered alerts left behind
// by an unclean crash.
func NewDurableAggregator(cfg AggregatorConfig, db *sql.DB, emit func(rules.Digest)) (*Aggregator, error) {
	if db != nil {
		if _, err := db.Exec(digestPendingSchema); err != nil {
			return nil, fmt.Errorf("init digest_pending schema: %w", err)
		}
		if _, err := db.Exec(`ALTER TABLE digest_pending ADD COLUMN alert_id INTEGER NOT NULL DEFAULT 0`); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return nil, fmt.Errorf("migrate digest_pending: %w", err)
		}
	}
	a := NewAggregator(cfg, emit)
	a.db = db
	return a, nil
}

// SetConfig hot-updates the aggregator configuration at runtime without restart.
// If batching is disabled (GroupWait == 0), any currently buffered buckets are
// flushed immediately so no alerts stay stranded.
func (a *Aggregator) SetConfig(cfg AggregatorConfig) {
	norm := cfg.normalized()
	a.mu.Lock()
	a.cfg = norm
	disable := norm.GroupWait <= 0
	a.mu.Unlock()
	if disable {
		a.Flush()
	}
}

// Config returns the active aggregator configuration.
func (a *Aggregator) Config() AggregatorConfig {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg
}

// RecoverPending loads any buffered alerts persisted before a crash, groups
// them by digest key, emits their summaries, and clears digest_pending.
func (a *Aggregator) RecoverPending() int {
	if a.db == nil || a.emit == nil {
		return 0
	}
	rows, err := a.db.Query(`SELECT id, group_key, alert_json, alert_id FROM digest_pending ORDER BY id ASC`)
	if err != nil {
		a.noteError("recover pending digest query", err)
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	grouped := make(map[string]*digestBucket)
	var order []string
	var maxID, n int64
	for rows.Next() {
		var id int64
		var key, raw string
		var al rules.Alert
		if err := rows.Scan(&id, &key, &raw, &al.StoreID); err != nil {
			a.noteError("read pending digest", err)
			continue
		}
		maxID = max(maxID, id)
		if err := json.Unmarshal([]byte(raw), &al); err != nil {
			a.noteError("read pending digest", fmt.Errorf("row %d cannot be read and is dropped: %w", id, err))
			continue
		}
		if grouped[key] == nil {
			grouped[key] = &digestBucket{}
			order = append(order, key)
		}
		grouped[key].add(al, a.cfg.MaxSamples)
		n++
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		a.noteError("read pending digest", err)
	}
	a.recovered.Add(n)
	before := a.emitted.Load()
	for _, k := range order {
		a.out = append(a.out, outgoing{digest: a.digest(k, grouped[k])})
	}
	a.drain()
	if _, err := a.db.Exec(`DELETE FROM digest_pending WHERE id <= ?`, maxID); err != nil {
		a.noteError("clear recovered pending digest", err)
	}
	return int(a.emitted.Load() - before)
}

// Submit feeds a notifiable alert into the digest valve.
// Returns true if the alert was buffered into a digest bucket, or false if sent immediately.
func (a *Aggregator) Submit(al rules.Alert) bool {
	a.received.Add(1)
	if a.emit == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	defer a.drain()
	alone := &digestBucket{}
	alone.add(al, a.cfg.MaxSamples)
	now := outgoing{digest: buildDigest(digestGroupKey(al), alone.items, false, a.cfg)}
	if a.cfg.GroupWait <= 0 || a.closed {
		a.out = append(a.out, now)
		return false
	}
	key, b := a.bucketFor(&al)
	if al.Recovered && (b == nil || len(b.items) == 0) {
		first := b == nil || !b.upSent
		if b == nil {
			b = a.open(key, &digestBucket{ongoing: true}, a.cfg.GroupWait)
		} else {
			b.fireIn(min(a.cfg.GroupWait, a.cfg.GroupInterval)) // the rest of the good news need not wait for the interval
		}
		b.upSent = true
		if first {
			a.out = append(a.out, now)
			return false
		}
	}
	// Persist before releasing lock so a crash immediately after Submit never loses al.
	// If durable persistence fails, fail open and emit immediately rather than holding
	// an unpersisted alert only in volatile RAM.
	rowID, err := a.persistPending(key, al)
	if err != nil {
		a.out = append(a.out, now)
		return false
	}
	if b == nil {
		b = a.open(key, &digestBucket{}, a.cfg.GroupWait)
	}
	b.add(al, a.cfg.MaxSamples)
	b.maxRowID = max(b.maxRowID, rowID)
	return true
}

// bucketFor finds where an alert belongs: with what is already waiting about the same thing, or
// else with its group. The two differ when an incident on the device began in between.
func (a *Aggregator) bucketFor(al *rules.Alert) (string, *digestBucket) {
	for k, b := range a.buckets {
		if b.index[itemKey(al)] != nil {
			return k, b
		}
	}
	k := digestGroupKey(*al)
	return k, a.buckets[k]
}

func (a *Aggregator) open(key string, b *digestBucket, wait time.Duration) *digestBucket {
	a.buckets[key] = b
	b.timer, b.due = time.AfterFunc(wait, func() { a.flushKey(key, b) }), time.Now().Add(wait)
	return b
}

func (b *digestBucket) fireIn(wait time.Duration) {
	b.timer.Reset(wait)
	b.due = time.Now().Add(wait)
}

// drain sends what is due, in order, without holding mu meanwhile. A call while another
// goroutine (or, from within emit, this one) is sending leaves the work to that one.
// The caller holds mu.
func (a *Aggregator) drain() {
	if a.sending {
		return
	}
	a.sending = true
	for len(a.out) > 0 {
		o := a.out[0]
		a.out = a.out[1:]
		a.mu.Unlock()
		if n := len(o.digest.Parts); n > 0 {
			a.emitted.Add(int64(n))
			a.emit(o.digest)
		}
		a.deletePendingUpTo(o.key, o.upTo)
		a.mu.Lock()
	}
	a.sending = false
	a.sent.Broadcast()
}

// release takes a bucket out and makes its content due. The caller holds mu and drains.
func (a *Aggregator) release(key string, b *digestBucket) {
	if b.timer != nil {
		b.timer.Stop()
	}
	delete(a.buckets, key)
	if len(b.items) > 0 {
		a.out = append(a.out, outgoing{key, b.maxRowID, a.digest(key, b)})
	}
}

// Flush immediately emits all pending digest buckets, then deletes only the flushed rows.
func (a *Aggregator) Flush() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.flush()
}

func (a *Aggregator) flush() {
	for _, k := range slices.Sorted(maps.Keys(a.buckets)) {
		a.release(k, a.buckets[k])
	}
	a.drain()
	for a.sending { // by another goroutine
		a.sent.Wait()
	}
}

// Close stops all pending timers and synchronously flushes every remaining bucket
// so no alert is lost on graceful shutdown.
func (a *Aggregator) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closed = true
	a.flush()
}

// Waiting lists the digests being collected, the next one to be sent first.
func (a *Aggregator) Waiting() []Waiting {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []Waiting
	for k, b := range a.buckets {
		if len(b.items) == 0 {
			continue
		}
		out = append(out, Waiting{Digest: buildDigest(k, b.items, b.ongoing, a.cfg), Since: b.items[0].first.Time, SendAt: b.due, Ongoing: b.ongoing})
	}
	slices.SortFunc(out, func(x, y Waiting) int { return cmp.Or(x.SendAt.Compare(y.SendAt), cmp.Compare(x.Group, y.Group)) })
	return out
}

// Stats returns current flood-reduction counters.
func (a *Aggregator) Stats() AggregatorStats {
	a.mu.Lock()
	pending := 0
	for _, b := range a.buckets {
		if len(b.items) > 0 {
			pending++
		}
	}
	a.mu.Unlock()
	return AggregatorStats{
		Received:       a.received.Load(),
		Emitted:        a.emitted.Load(),
		Collapsed:      a.collapsed.Load(),
		Recovered:      a.recovered.Load(),
		Held:           a.held.Load(),
		PersistErrors:  a.persistErrors.Load(),
		PendingBuckets: pending,
	}
}

func (a *Aggregator) noteError(op string, err error) {
	if err == nil {
		return
	}
	a.persistErrors.Add(1)
	if a.OnError != nil {
		a.OnError(op, err)
	}
}

func (a *Aggregator) persistPending(gkey string, al rules.Alert) (int64, error) {
	if a.db == nil {
		return 0, nil
	}
	b, err := json.Marshal(al)
	if err != nil {
		a.noteError("marshal pending digest", err)
		return 0, err
	}
	res, err := a.db.Exec(
		`INSERT INTO digest_pending(group_key, alert_json, created_ms, alert_id) VALUES(?, ?, ?, ?)`,
		gkey, string(b), time.Now().UTC().UnixMilli(), al.StoreID,
	)
	if err != nil {
		a.noteError("persist pending digest", err)
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		a.noteError("read pending digest rowid", err)
		return 0, err
	}
	return id, nil
}

func (a *Aggregator) deletePendingUpTo(gkey string, maxRowID int64) {
	if a.db == nil || maxRowID <= 0 {
		return
	}
	if _, err := a.db.Exec(`DELETE FROM digest_pending WHERE group_key = ? AND id <= ?`, gkey, maxRowID); err != nil {
		a.noteError("delete pending digest", err)
	}
}

func (a *Aggregator) flushKey(key string, b *digestBucket) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.buckets[key] != b { // released in the meantime
		return
	}
	if len(b.items) == 0 { // quiet for a whole interval: the next alert starts a new digest
		delete(a.buckets, key)
		return
	}
	a.release(key, b)
	a.open(key, &digestBucket{ongoing: true}, a.cfg.GroupInterval)
	a.drain()
}

func itemKey(al *rules.Alert) string { return al.Rule + "\x00" + al.Key }

func (b *digestBucket) add(al rules.Alert, maxSamples int) {
	k := itemKey(&al)
	it := b.index[k]
	if it == nil {
		it = &digestItem{first: al, last: al.Time, level: al.Level, sev: al.Severity}
		if b.index == nil {
			b.index = map[string]*digestItem{}
		}
		b.index[k] = it
		b.items = append(b.items, it)
	}
	if al.Time.After(it.last) {
		it.last = al.Time
	}
	if al.StoreID > 0 {
		it.rows = append(it.rows, al.StoreID)
	}
	if it.back = al.Recovered; al.Recovered {
		it.ups++
		return
	}
	it.n++
	if al.New > 0 {
		it.hits += al.New // the windows of two alerts overlap, so their counts must not be added up
	} else {
		it.hits += max(1, al.Count)
	}
	if severityRank(al.Level) > severityRank(it.level) {
		it.level = al.Level
	}
	if severityRank(al.Severity) > severityRank(it.sev) {
		it.sev = al.Severity
	}
	lines := al.Samples
	if len(lines) == 0 {
		lines = []string{al.Message}
	}
	for _, l := range lines {
		if l = strings.TrimSpace(l); l != "" && len(it.samples) < maxSamples && !slices.Contains(it.samples, l) {
			it.samples = append(it.samples, l)
		}
	}
}

// digest builds the notification for what a bucket collected, leaving out what was silenced since.
func (a *Aggregator) digest(key string, b *digestBucket) rules.Digest {
	live, n := b.items[:0:0], 0
	for _, it := range b.items {
		if a.Hold != nil && a.Hold(&it.first) {
			a.held.Add(int64(it.n + it.ups))
			continue
		}
		live = append(live, it)
		n += it.n + it.ups
	}
	if len(live) == 0 {
		return rules.Digest{}
	}
	out := buildDigest(key, live, b.ongoing, a.cfg)
	a.collapsed.Add(int64(max(0, n-len(out.Parts))))
	return out
}

// buildDigest is the notification about these items: its messages and what they stand for.
func buildDigest(key string, items []*digestItem, ongoing bool, cfg AggregatorConfig) rules.Digest {
	d := rules.Digest{Group: key, Parts: buildDigestParts(items, ongoing, cfg)}
	named := map[string]bool{}
	for _, it := range items {
		d.Alerts += it.n + it.ups
		d.Hits += it.hits
		d.Rows = append(d.Rows, it.rows...)
		if t := shortTarget(it.first); !named[t] {
			named[t] = true
			d.Targets = append(d.Targets, t)
		}
	}
	return d
}

// buildDigestParts constructs one or more paginated summary alerts so EVERY
// affected target is listed verbatim without truncation, while keeping each
// individual notification compact for mobile channels.
func buildDigestParts(items []*digestItem, ongoing bool, cfg AggregatorConfig) []rules.Alert {
	if len(items) == 1 && items[0].n+items[0].ups == 1 {
		return []rules.Alert{items[0].first} // nothing to sum up
	}
	base, over := items[0].first, true // over: everything in here has recovered
	if i := slices.IndexFunc(items, func(it *digestItem) bool { return !it.back }); i >= 0 {
		base, over = items[i].first, false
	}
	from, to := base.Time, base.Time
	alerts, ups, hits, lines, manyRules := 0, 0, 0, 0, false
	var samples []string
	for _, it := range items {
		alerts, ups, hits = alerts+it.n, ups+it.ups, hits+it.hits
		if it.first.Time.Before(from) {
			from = it.first.Time
		}
		if it.last.After(to) {
			to = it.last
		}
		if !it.back && severityRank(it.level) > severityRank(base.Level) {
			base.Level = it.level
		}
		if !it.back && severityRank(it.sev) > severityRank(base.Severity) {
			base.Severity = it.sev
		}
		manyRules = manyRules || it.first.Rule != base.Rule
		lines += len(it.samples)
		samples = append(samples, it.samples[:min(len(it.samples), max(0, cfg.MaxSamples-len(samples)))]...)
	}
	if base.Recovered = over; over {
		base.Level, base.Severity = "info", "info"
	}
	base.Time, base.Count, base.Samples, base.Details = to, max(1, hits), samples, nil
	device := firstNonBlank(base.Host, base.Addr, base.Key)

	list := slices.Clone(items)
	slices.SortStableFunc(list, func(x, y *digestItem) int { return cmp.Compare(y.n, x.n) })
	named := false // whether the targets say more than the device
	var targets []string
	for _, it := range list {
		s := shortTarget(it.first)
		named = named || s != device
		if manyRules {
			s = it.first.Rule + ": " + s
		}
		var notes []string
		if it.n > 1 {
			notes = append(notes, fmt.Sprintf("x%d", it.n))
		}
		if it.back && it.n > 0 {
			notes = append(notes, "recovered")
			named = true
		}
		if len(notes) > 0 {
			s += " (" + strings.Join(notes, ", ") + ")"
		}
		targets = append(targets, s)
	}

	pages := max(1, (len(targets)+cfg.PageSize-1)/cfg.PageSize)
	out := make([]rules.Alert, 0, pages)
	for p := range pages {
		part := base
		var sb strings.Builder
		if pages > 1 {
			fmt.Fprintf(&sb, "[Part %d/%d] ", p+1, pages)
		}
		switch {
		case alerts == 0:
			fmt.Fprintf(&sb, "%d recovered", ups)
		case ongoing:
			fmt.Fprintf(&sb, "Ongoing digest (+%s)", count(alerts, "alert"))
		default:
			fmt.Fprintf(&sb, "Aggregated %s", count(alerts, "alert"))
		}
		if over && alerts > 0 {
			sb.WriteString(", all recovered")
		}
		if hits > alerts {
			fmt.Fprintf(&sb, ", %d hits", hits)
		}
		if device != "" {
			fmt.Fprintf(&sb, " on %s", device)
		}
		if span := to.Sub(from).Round(time.Second); span > 0 {
			fmt.Fprintf(&sb, " over %s", span)
		}
		if named || manyRules {
			start, end := p*cfg.PageSize, min((p+1)*cfg.PageSize, len(targets))
			fmt.Fprintf(&sb, "\nAffected (%d total, showing %d-%d):", len(targets), start+1, end)
			for _, t := range targets[start:end] {
				sb.WriteString("\n- " + t)
			}
		}
		if p > 0 { // continuation pages do not repeat the logs
			part.Samples = nil
		} else if len(samples) > 0 {
			show := samples[:1]
			if !named { // the logs are all there is to tell the alerts apart, such as the neighbours of a router
				show = samples[:min(5, len(samples))]
			}
			sb.WriteString("\nLog: " + strings.Join(show, "\nLog: "))
			if !named && lines > len(show) {
				fmt.Fprintf(&sb, "\n(%d different logs in all; see the console)", lines)
			}
		}
		part.Text = sb.String()
		out = append(out, part)
	}
	return out
}

func count(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}

func firstNonBlank(ss ...string) string {
	for _, s := range ss {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

func digestGroupKey(al rules.Alert) string {
	dev := strings.ToLower(firstNonBlank(al.Host, al.Addr, al.Key))
	if m := strings.TrimSpace(al.Merged); m != "" {
		return dev + "\x00merged:" + strings.ToLower(m)
	}
	return dev + "\x00rule:" + strings.ToLower(strings.TrimSpace(al.Rule))
}

// shortTarget is what an alert is about, without the device name the digest starts with.
func shortTarget(al rules.Alert) string {
	k := strings.TrimSpace(al.Key)
	if _, rest, ok := strings.Cut(k, "|"); ok && rest != "" {
		return strings.TrimSpace(rest)
	}
	if rest, ok := strings.CutPrefix(k, strings.TrimSpace(al.Host)+" "); ok && al.Host != "" {
		return rest
	}
	return k
}

func severityRank(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "critical", "crit", "emerg", "alert", "err", "error":
		return 3
	case "warning", "warn":
		return 2
	case "info", "notice", "debug":
		return 1
	default:
		return 0
	}
}
