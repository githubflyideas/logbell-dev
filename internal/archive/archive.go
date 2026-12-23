// Package archive writes received originals live as plain-text files by device, replacing the centralized-collection archive rsyslog would keep:
//
//	<data dir>/hosts/<source IP>/2026-12-09.log      today, appended live
//	<data dir>/hosts/<source IP>/2026-12-08.log.gz   compressed automatically after its day; zcat / zgrep read it directly
//	<data dir>/hosts/SHA256SUMS                    SHA-256 of each compressed file; sha256sum -c verifies the archive was not altered
//
// One entry per line: receive time (RFC 3339, milliseconds, local timezone), source IP, original. \r, \n and \ in the original are escaped as \\r, \\n and \\\\,
// so one log is always one line. Directory names use only the source IP (device-reported hostnames are not trusted); nothing a device sends can decide where files are written.
//
// Files are not auto-deleted: the database keeps only recent data (90 days by default) for web queries, this is the long-term archive. When the disk really fills, Guard deletes the oldest day.
package archive

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

const (
	dateLayout = "2006-01-02"
	lineLayout = "2006-01-02T15:04:05.000Z07:00"
	maxOpen    = 256 // cap on simultaneously open files; beyond it the longest-unwritten is closed
	sumsFile   = "SHA256SUMS"
)

// Options controls the time source and disk-space query, replaced in tests.
type Options struct {
	Now       func() time.Time
	Location  *time.Location                                   // timezone by which files split into days; default local timezone
	FreeSpace func(dir string) (free, total uint64, err error) // by default queries the disk holding the data directory
}

// Writer is concurrency-safe.
type Writer struct {
	dir        string // <data dir>/hosts
	programDir string
	workDir    string
	opt        Options

	mu    sync.Mutex
	files map[string]*hostFile // key: directory name (source IP)
	tick  uint64

	sumMu sync.Mutex // SHA256SUMS appends
	bg    sync.WaitGroup

	lines, errs atomic.Int64
	errMu       sync.Mutex
	lastErr     error

	lowAlerted atomic.Bool // Guard writes, Stats reads.
}

type hostFile struct {
	f    *os.File
	w    *bufio.Writer
	day  string
	used uint64
}

// Open creates the hosts directory and, in the background, compresses .log files left by the previous run that are not today's.
func Open(dataDir string, opt Options) (*Writer, error) {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Location == nil {
		opt.Location = time.Local
	}
	if opt.FreeSpace == nil {
		opt.FreeSpace = diskFree
	}
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("resolve data directory: %w", err)
	}
	w := &Writer{dir: filepath.Join(abs, "hosts"), opt: opt, files: map[string]*hostFile{}}
	w.workDir, _ = os.Getwd() // empty only hides the working-directory row on the health page
	if exe, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			w.programDir = filepath.Dir(real)
		}
	}
	if err := os.MkdirAll(w.dir, 0o700); err != nil {
		return nil, fmt.Errorf("cannot create the log archive directory: %w", err)
	}
	today := opt.Now().In(opt.Location).Format(dateLayout)
	old, _ := filepath.Glob(filepath.Join(w.dir, "*", "*.log")) // only fails on a malformed pattern, and this one is fixed
	for _, p := range old {
		if strings.TrimSuffix(filepath.Base(p), ".log") < today {
			w.compressLater(p)
		}
	}
	return w, nil
}

// Dir is the archive directory (<data dir>/hosts).
func (w *Writer) Dir() string { return w.dir }

// Write appends one entry. Write failures only count; reception and alerting are unaffected.
func (w *Writer) Write(m syslog.Message) {
	name := dirName(m.Source)
	at := m.Received
	if at.IsZero() {
		at = w.opt.Now()
	}
	at = at.In(w.opt.Location)
	d := at.Format(dateLayout)

	w.mu.Lock()
	defer w.mu.Unlock()
	w.tick++
	hf := w.files[name]
	if hf != nil && hf.day != d {
		w.closeFile(name, hf, true)
		hf = nil
	}
	if hf == nil {
		if len(w.files) >= maxOpen {
			w.evictLocked()
		}
		p := filepath.Join(w.dir, name, d+".log")
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			w.fail(err)
			return
		}
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			w.fail(err)
			return
		}
		hf = &hostFile{f: f, w: bufio.NewWriterSize(f, 16<<10), day: d}
		w.files[name] = hf
	}
	hf.used = w.tick
	hf.w.WriteString(at.Format(lineLayout))
	hf.w.WriteByte(' ')
	hf.w.WriteString(m.Source)
	hf.w.WriteByte(' ')
	hf.w.WriteString(escape(m.Raw))
	if err := hf.w.WriteByte('\n'); err != nil {
		w.fail(err)
		return
	}
	w.lines.Add(1)
}

// Flush writes buffers to files and closes files whose day has passed (handing them to background compression). Called once a second.
func (w *Writer) Flush() error {
	today := w.opt.Now().In(w.opt.Location).Format(dateLayout)
	w.mu.Lock()
	defer w.mu.Unlock()
	var first error
	for name, hf := range w.files {
		if hf.day < today {
			w.closeFile(name, hf, true)
			continue
		}
		if err := hf.w.Flush(); err != nil {
			w.fail(err)
			if first == nil {
				first = err
			}
		}
	}
	return first
}

// Close flushes buffers, closes files, and waits for background compression to finish.
func (w *Writer) Close() error {
	w.mu.Lock()
	for name, hf := range w.files {
		w.closeFile(name, hf, false)
	}
	w.mu.Unlock()
	w.bg.Wait()
	return nil
}

// Wait waits for background compression to finish (used in tests and at exit).
func (w *Writer) Wait() { w.bg.Wait() }

func (w *Writer) evictLocked() {
	var victim string
	var oldest uint64 = ^uint64(0)
	for name, hf := range w.files {
		if hf.used < oldest {
			victim, oldest = name, hf.used
		}
	}
	if victim != "" {
		w.closeFile(victim, w.files[victim], false)
	}
}

// closeFile closes a file; with dayOver the file date has passed and it goes to background compression. The caller holds w.mu.
func (w *Writer) closeFile(name string, hf *hostFile, dayOver bool) {
	if err := hf.w.Flush(); err != nil {
		w.fail(err)
	}
	if err := hf.f.Close(); err != nil {
		w.fail(err)
	}
	delete(w.files, name)
	if dayOver {
		w.compressLater(hf.f.Name())
	}
}

func (w *Writer) compressLater(p string) {
	w.bg.Add(1)
	go func() {
		defer w.bg.Done()
		if err := w.compress(p); err != nil {
			w.fail(err)
			log.Printf("cannot compress log archive %s: %v", p, err)
		}
	}()
}

// compress compresses x.log to x.log.gz (if a same-name archive exists, appends one gzip member; zcat still reads it whole),
// records the SHA-256, then deletes x.log.
func (w *Writer) compress(p string) error {
	src, err := os.Open(p)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }() // read-only; the success path closes it before Remove and checks that
	gzPath := p + ".gz"
	dst, err := os.OpenFile(gzPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	z := gzip.NewWriter(dst)
	if _, err := io.Copy(z, src); err != nil {
		return errors.Join(err, dst.Close())
	}
	if err := z.Close(); err != nil {
		return errors.Join(err, dst.Close())
	}
	if err := dst.Sync(); err != nil {
		return errors.Join(err, dst.Close())
	}
	if err := dst.Close(); err != nil {
		return err
	}
	sum, err := fileSHA256(gzPath)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(w.dir, gzPath)
	if err != nil {
		return err
	}
	w.sumMu.Lock()
	f, err := os.OpenFile(filepath.Join(w.dir, sumsFile), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err == nil {
		_, err = fmt.Fprintf(f, "%s  %s\n", sum, filepath.ToSlash(rel))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	w.sumMu.Unlock()
	if err != nil {
		return err
	}
	if err := src.Close(); err != nil { // Windows cannot remove an open file
		return err
	}
	return os.Remove(p)
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }() // read-only
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (w *Writer) fail(err error) {
	w.errs.Add(1)
	w.errMu.Lock()
	w.lastErr = err
	w.errMu.Unlock()
}

// dirName turns a source IP into a safe directory name: keeps only digits, letters, dots and dashes, colons become _ (Windows forbids colons),
// strips the IPv6 %interface suffix; if what remains is empty or . / .. it uses unknown.
func dirName(src string) string {
	if i := strings.IndexByte(src, '%'); i >= 0 {
		src = src[:i]
	}
	var b strings.Builder
	for _, r := range src {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '.', r == '-':
			b.WriteRune(r)
		case r == ':':
			b.WriteByte('_')
		}
	}
	s := strings.Trim(b.String(), ".")
	if s == "" || len(s) > 64 {
		return "unknown"
	}
	return s
}

var escaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, "\r", `\r`)

func escape(s string) string {
	if !strings.ContainsAny(s, "\\\n\r") {
		return s
	}
	return escaper.Replace(s)
}

// Volume describes the filesystem holding one directory.
type Volume struct {
	Dir     string  `json:"dir"`
	FreePct float64 `json:"free_pct"`
	Free    uint64  `json:"free_bytes"`
	Total   uint64  `json:"total_bytes"`
	Known   bool    `json:"disk_known"`
	Low     bool    `json:"disk_low"`
}

func (w *Writer) volume(dir string) Volume {
	if dir == "" {
		return Volume{}
	}
	v := Volume{Dir: dir}
	v.Free, v.Total, v.FreePct, v.Known = w.space(dir)
	v.Low = v.Known && v.FreePct < WarnPct
	return v
}

// Stats is the archive overview, shown on the system page and in the health check.
type Stats struct {
	Program Volume  `json:"program"`
	Working Volume  `json:"working"`
	Data    Volume  `json:"data"`
	Dir     string  `json:"dir"`
	Lines   int64   `json:"lines"`  // lines written since this startup
	Errors  int64   `json:"errors"` // write failure count
	LastErr string  `json:"last_error,omitempty"`
	Days    int     `json:"days"`   // days covered by the archive
	Oldest  string  `json:"oldest"` // earliest day
	Hosts   int     `json:"hosts"`  // device (source) count
	Bytes   int64   `json:"bytes"`  // archive size
	FreePct float64 `json:"free_pct"`
	Free    uint64  `json:"free_bytes"`
	Total   uint64  `json:"total_bytes"`
	Known   bool    `json:"disk_known"`
	Low     bool    `json:"disk_low"`
}

// Errors returns the number of failed writes since startup, without the
// directory walk that Stats does.
func (w *Writer) Errors() int64 { return w.errs.Load() }

// Stats scans the archive directory once.
func (w *Writer) Stats() Stats {
	st := Stats{Dir: w.dir, Lines: w.lines.Load(), Errors: w.errs.Load()}
	w.errMu.Lock()
	if w.lastErr != nil {
		st.LastErr = w.lastErr.Error()
	}
	w.errMu.Unlock()
	days := map[string]bool{}
	hosts, err := os.ReadDir(w.dir)
	if err != nil && st.LastErr == "" {
		st.LastErr = err.Error()
	}
	for _, h := range hosts {
		if !h.IsDir() {
			continue
		}
		st.Hosts++
		files, _ := os.ReadDir(filepath.Join(w.dir, h.Name())) // a host directory removed mid-scan just counts as empty
		for _, f := range files {
			if d, ok := fileDay(f.Name()); ok {
				days[d] = true
				// do not use f.Info(): on Windows the directory-entry size of a still-open file is stale (often 0)
				if info, err := os.Stat(filepath.Join(w.dir, h.Name(), f.Name())); err == nil {
					st.Bytes += info.Size()
				}
			}
		}
	}
	st.Days = len(days)
	for d := range days {
		if st.Oldest == "" || d < st.Oldest {
			st.Oldest = d
		}
	}
	st.Program = w.volume(w.programDir)
	st.Working = w.volume(w.workDir)
	st.Data = w.volume(filepath.Dir(w.dir))
	st.Free, st.Total, st.FreePct, st.Known = w.space(w.dir)
	st.Low = st.Known && (st.FreePct < WarnPct || (w.lowAlerted.Load() && st.FreePct < RecoverPct))
	return st
}

// fileDay extracts the date from 2026-12-09.log / 2026-12-09.log.gz.
func fileDay(name string) (string, bool) {
	d := strings.TrimSuffix(strings.TrimSuffix(name, ".gz"), ".log")
	if d == name || len(d) != len(dateLayout) {
		return "", false
	}
	if _, err := time.Parse(dateLayout, d); err != nil {
		return "", false
	}
	return d, true
}

// ---- disk guard ----

// Free-space thresholds (percent).
const (
	WarnPct    = 20.0 // below it, alert
	RecoverPct = 25.0 // after alerting, back above it reports recovery (a gap, so it does not flap around 20%)
	DeletePct  = 5.0  // below it, delete the oldest day
)

// EventKind is what Guard reports.
type EventKind int

const (
	LowSpace        EventKind = iota + 1 // free space below 20%
	SpaceRecovered                       // back above 25%
	DeletedDay                           // critical space; deleted the oldest day archive
	NothingToDelete                      // critical space, but no archive besides today remains to delete
)

// Event is one disk-guard outcome.
type Event struct {
	Kind    EventKind
	FreePct float64
	Free    uint64
	Day     string // DeletedDay: the date deleted
	Files   int    // DeletedDay: the number of files deleted
}

// Starved means the archive has nothing left to delete and the disk is still short: the caller should clean the oldest data in the database.
func (e Event) Starved() bool { return e.Kind == NothingToDelete }

// A full volume is a valid measurement. Missing or inconsistent readings
// must never authorize deletion or be reported as a healthy disk.
func (w *Writer) space(dir string) (free, total uint64, pct float64, known bool) {
	free, total, err := w.opt.FreeSpace(dir)
	if err != nil || total == 0 || free > total {
		return 0, 0, 0, false
	}
	return free, total, float64(free) * 100 / float64(total), true
}

// CriticalSpace checks the actual database directory, which may be on
// a different volume from the archive.
func (w *Writer) CriticalSpace(dir string) bool {
	_, _, pct, known := w.space(dir)
	return known && pct < DeletePct
}

// Guard checks free disk space, called once a minute. Called only from the goroutine Guard lives in.
func (w *Writer) Guard() []Event {
	free, _, pct, known := w.space(w.dir)
	if !known {
		return nil
	}
	var ev []Event
	switch {
	case pct < WarnPct && !w.lowAlerted.Load():
		w.lowAlerted.Store(true)
		ev = append(ev, Event{Kind: LowSpace, FreePct: pct, Free: free})
	case pct >= RecoverPct && w.lowAlerted.Load():
		w.lowAlerted.Store(false)
		ev = append(ev, Event{Kind: SpaceRecovered, FreePct: pct, Free: free})
	}
	today := w.opt.Now().In(w.opt.Location).Format(dateLayout)
	for pct < DeletePct {
		d, files, err := w.oldestDay(today)
		if err != nil {
			w.fail(err)
			break
		}
		if d == "" {
			ev = append(ev, Event{Kind: NothingToDelete, FreePct: pct, Free: free})
			break
		}
		n := 0
		for _, p := range files {
			if err := os.Remove(p); err == nil {
				n++
			} else if !errors.Is(err, os.ErrNotExist) {
				w.fail(err)
			}
		}
		if n == 0 { // cannot delete (permissions etc.); do not loop forever
			break
		}
		ev = append(ev, Event{Kind: DeletedDay, FreePct: pct, Free: free, Day: d, Files: n})
		free, _, pct, known = w.space(w.dir)
		if !known {
			break
		}
	}
	return ev
}

// oldestDay finds the earliest day before today and all its files.
func (w *Writer) oldestDay(today string) (string, []string, error) {
	byDay := map[string][]string{}
	hosts, err := os.ReadDir(w.dir)
	if err != nil {
		return "", nil, err
	}
	for _, h := range hosts {
		if !h.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(w.dir, h.Name()))
		if err != nil {
			return "", nil, err
		}
		for _, f := range files {
			if d, ok := fileDay(f.Name()); ok && d < today {
				byDay[d] = append(byDay[d], filepath.Join(w.dir, h.Name(), f.Name()))
			}
		}
	}
	if len(byDay) == 0 {
		return "", nil, nil
	}
	days := make([]string, 0, len(byDay))
	for d := range byDay {
		days = append(days, d)
	}
	sort.Strings(days)
	return days[0], byDay[days[0]], nil
}
