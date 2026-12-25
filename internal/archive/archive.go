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
	maxOpen    = 1024 // cap on files kept open between writes; a device beyond it is opened and closed on every flush
	sumsFile   = "SHA256SUMS"

	flushAt    = 16 << 10         // a device's buffer is written out at this size, and otherwise once a second
	maxPending = 64 << 20         // lines held in memory while the disk refuses them; beyond it new lines are lost and counted
	idleClose  = 10 * time.Minute // a silent device gives its file handle back
	dayGrace   = 2 * time.Minute  // yesterday is compressed this long after midnight, once lines still being parsed have arrived
	sweepEvery = time.Hour        // retry of days left uncompressed (a failed attempt, or a device that went silent)
	packers    = 2                // days compressed at the same time, so midnight does not take every core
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

	mu      sync.Mutex
	files   map[string]*hostFile // key: path of the .log file; around midnight a device has two
	handles int                  // open files among them
	keep    int                  // cap on handles
	pending int                  // bytes in all buffers
	queued  map[string]bool      // paths waiting for compression or being compressed
	packed  map[string]int64     // bytes already archived of a .log that could not be deleted (Windows, while someone reads it)
	closing bool                 // Close was called: compression not started yet is left for the next start
	swept   string               // the first day not yet over at the last sweep
	sweepAt time.Time            // next retry sweep

	sumMu sync.Mutex // SHA256SUMS writes
	slots chan struct{}
	bg    sync.WaitGroup

	lines, errs atomic.Int64
	errMu       sync.Mutex
	lastErr     error
	lastErrAt   time.Time

	lowAlerted atomic.Bool // Guard writes, Stats reads.

	walkMu   sync.Mutex // guards the last count of the files
	walked   Stats
	walkNext time.Time // not before this
}

// hostFile is one device's file of one day. What the disk has not taken yet stays in buf and
// is written on the next flush, so a disk that is full or gone for a moment costs no line.
type hostFile struct {
	path  string
	f     *os.File // nil while closed; opened again when there is something to write
	buf   []byte
	lines int64 // lines in buf
	day   string
	used  time.Time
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
	w := &Writer{dir: filepath.Join(abs, "hosts"), opt: opt, files: map[string]*hostFile{}, queued: map[string]bool{}, packed: map[string]int64{},
		keep: maxOpen, slots: make(chan struct{}, packers)}
	w.workDir, _ = os.Getwd() // empty only hides the working-directory row on the health page
	if exe, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			w.programDir = filepath.Dir(real)
		}
	}
	if err := os.MkdirAll(w.dir, 0o700); err != nil {
		return nil, fmt.Errorf("cannot create the log archive directory: %w", err)
	}
	w.mu.Lock()
	w.sweepLocked(opt.Now(), opt.Now().In(opt.Location).Format(dateLayout)) // nothing is being parsed yet, so no grace
	w.mu.Unlock()
	return w, nil
}

// Dir is the archive directory (<data dir>/hosts).
func (w *Writer) Dir() string { return w.dir }

// Write appends one entry. Write failures only count; reception and alerting are unaffected.
func (w *Writer) Write(m syslog.Message) {
	now := w.opt.Now()
	at := m.Received
	if at.IsZero() {
		at = now
	}
	at = at.In(w.opt.Location)
	line := make([]byte, 0, len(lineLayout)+len(m.Source)+len(m.Raw)+16)
	line = at.AppendFormat(line, lineLayout)
	line = append(line, ' ')
	line = append(line, m.Source...)
	line = append(line, ' ')
	line = append(line, escape(m.Raw)...)
	line = append(line, '\n')
	day := at.Format(dateLayout)
	p := filepath.Join(w.dir, dirName(m.Source), day+".log")

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.pending+len(line) > maxPending {
		w.fail(fmt.Errorf("the disk has not accepted log archive writes for a while and %d MiB are waiting; new lines are lost", maxPending>>20))
		return
	}
	hf := w.files[p]
	if hf == nil {
		hf = &hostFile{path: p, day: day}
		w.files[p] = hf
	}
	hf.used = now
	hf.buf = append(hf.buf, line...)
	hf.lines++
	w.pending += len(line)
	if len(hf.buf) >= flushAt && len(hf.buf)-len(line) < flushAt { // once per crossing: while the disk refuses, only the second's flush retries
		_ = w.flushLocked(hf) // counted there, and the lines stay buffered
	}
}

// flushLocked writes a device's buffer out. On an error the rest stays in the buffer and the
// file is opened afresh the next time. The caller holds w.mu.
func (w *Writer) flushLocked(hf *hostFile) error {
	if len(hf.buf) == 0 {
		return nil
	}
	if hf.f == nil {
		if err := os.MkdirAll(filepath.Dir(hf.path), 0o700); err != nil {
			w.fail(err)
			return err
		}
		f, err := os.OpenFile(hf.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			w.fail(err)
			return err
		}
		hf.f = f
		w.handles++
	}
	n, err := hf.f.Write(hf.buf)
	w.pending -= n
	if err != nil {
		w.fail(err)
		hf.buf = append(hf.buf[:0], hf.buf[n:]...)
		w.closeLocked(hf)
		return err
	}
	w.lines.Add(hf.lines)
	hf.buf, hf.lines = hf.buf[:0], 0
	if w.handles > w.keep {
		w.closeLocked(hf)
	}
	return nil
}

// closeLocked gives the file handle back; the entry stays. The caller holds w.mu.
func (w *Writer) closeLocked(hf *hostFile) {
	if hf.f == nil {
		return
	}
	if err := hf.f.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
		w.fail(err)
	}
	hf.f = nil
	w.handles--
}

// dropLocked writes out and forgets one file; it stays when its lines cannot be written. The caller holds w.mu.
func (w *Writer) dropLocked(hf *hostFile) error {
	if err := w.flushLocked(hf); err != nil {
		return err
	}
	w.closeLocked(hf)
	delete(w.files, hf.path)
	return nil
}

// Flush writes buffers to files, and hands files whose day has passed to background compression. Called once a second.
func (w *Writer) Flush() error {
	now := w.opt.Now()
	open := now.Add(-dayGrace).In(w.opt.Location).Format(dateLayout) // the first day that may still get lines
	w.mu.Lock()
	defer w.mu.Unlock()
	var first error
	for _, hf := range w.files {
		var err error
		if hf.day < open {
			if err = w.dropLocked(hf); err == nil {
				w.compressLocked(hf.path)
			}
		} else if err = w.flushLocked(hf); err == nil && now.Sub(hf.used) > idleClose {
			err = w.dropLocked(hf)
		}
		if err != nil && first == nil {
			first = err
		}
	}
	if open > w.swept || !now.Before(w.sweepAt) {
		w.sweepLocked(now, open)
	}
	return first
}

// Close writes out buffers, closes files, and waits for compression already running. Days
// still waiting for compression are picked up at the next start, so stopping stays quick.
func (w *Writer) Close() error {
	w.mu.Lock()
	w.closing = true
	var first error
	for _, hf := range w.files {
		if err := w.dropLocked(hf); err != nil && first == nil {
			first = err
		}
	}
	w.mu.Unlock()
	w.bg.Wait()
	return first
}

// Wait waits for background compression to finish (used in tests).
func (w *Writer) Wait() { w.bg.Wait() }

// sweepLocked queues every .log file from before day open that no device is writing: left by
// an earlier run, by a device that has gone silent since, or by a failed attempt. The caller holds w.mu.
func (w *Writer) sweepLocked(now time.Time, open string) {
	w.swept, w.sweepAt = open, now.Add(sweepEvery)
	old, _ := filepath.Glob(filepath.Join(w.dir, "*", "*.log")) // only fails on a malformed pattern, and this one is fixed
	for _, p := range old {
		if strings.TrimSuffix(filepath.Base(p), ".log") < open && w.files[p] == nil {
			w.compressLocked(p)
		}
	}
}

// compressLocked queues one file for background compression. The caller holds w.mu.
func (w *Writer) compressLocked(p string) {
	if w.queued[p] || w.closing {
		return
	}
	w.queued[p] = true
	w.bg.Add(1)
	go func() {
		defer w.bg.Done()
		w.slots <- struct{}{}
		defer func() { <-w.slots }()
		w.mu.Lock()
		stop := w.closing
		w.mu.Unlock()
		if !stop {
			if err := w.compress(p); err != nil {
				w.fail(err)
				log.Printf("cannot compress log archive %s (the uncompressed file stays, and it is tried again within an hour): %v", p, err)
			}
		}
		w.mu.Lock()
		delete(w.queued, p)
		w.mu.Unlock()
	}()
}

// compress turns x.log into x.log.gz, records its SHA-256 and deletes x.log. An archive already
// there gets the new lines as one more gzip member, which zcat reads as one file. The result is
// built under a temporary name and put in place whole, so a crash at any point leaves
// either the old state or the new one, never half an archive.
func (w *Writer) compress(p string) error {
	gzPath := p + ".gz"
	rel, err := filepath.Rel(w.dir, gzPath)
	if err != nil {
		return err
	}
	tmp := gzPath + ".tmp"
	w.mu.Lock()
	done := w.packed[p]
	w.mu.Unlock()
	if st, err := os.Stat(p); err == nil && done > 0 && st.Size() == done { // archived by an earlier attempt, only the deletion is left
		return w.removeSource(p, done)
	}
	replaces, err := startArchive(tmp, gzPath)
	for err == nil {
		var n int64
		if n, err = appendMember(tmp, p, done); err != nil {
			break
		}
		done += n
		var sum string
		if sum, err = fileSHA256(tmp); err != nil {
			break
		}
		if err = w.recordSum(sum, filepath.ToSlash(rel), replaces); err != nil {
			break
		}
		replaces = true // from here on a second round replaces the line just recorded
		var ok bool
		if ok, err = w.commit(p, tmp, gzPath, done); ok {
			return err
		}
	}
	return errors.Join(err, removeIfThere(tmp))
}

// commit puts a finished archive in place and removes its source, unless lines were added to
// the source after the first done bytes were read; then it reports false and the caller goes on with the rest.
func (w *Writer) commit(p, tmp, gzPath string, done int64) (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if hf := w.files[p]; hf != nil {
		if err := w.dropLocked(hf); err != nil {
			return false, err
		}
	}
	st, err := os.Stat(p)
	if err != nil {
		return false, err
	}
	if st.Size() > done {
		return false, nil
	}
	if err := os.Rename(tmp, gzPath); err != nil {
		return false, err
	}
	return true, w.removeSourceLocked(p, done)
}

func (w *Writer) removeSource(p string, done int64) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.removeSourceLocked(p, done)
}

// removeSourceLocked deletes an archived .log. If that fails it remembers how much of it is in
// the archive, so the next attempt does not archive the same lines twice. The caller holds w.mu.
func (w *Writer) removeSourceLocked(p string, done int64) error {
	if err := os.Remove(p); err != nil {
		w.packed[p] = done
		return err
	}
	delete(w.packed, p)
	return nil
}

// startArchive creates tmp with what the archive at gzPath already holds, and reports whether there was one.
func startArchive(tmp, gzPath string) (existed bool, err error) {
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, dst.Close()) }()
	src, err := os.Open(gzPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = src.Close() }() // read-only
	size, err := wholeMembers(src)
	if err != nil {
		return true, err
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return true, err
	}
	_, err = io.CopyN(dst, src, size)
	return true, err
}

// wholeMembers returns how much of an existing archive to carry over: all of it, except a last
// member cut short. Releases up to 3.7.2 appended in place, so a crash could leave one;
// its lines are all still in the .log file about to be compressed.
func wholeMembers(f *os.File) (int64, error) {
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	cr := &countReader{r: bufio.NewReader(f)}
	var z gzip.Reader
	for {
		start := cr.n
		err := z.Reset(cr)
		if err == nil {
			z.Multistream(false)
			_, err = io.Copy(io.Discard, &z)
		}
		var disk *os.PathError
		switch {
		case err == nil:
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF): // the end, or a member cut short
			return start, nil
		case errors.As(err, &disk):
			return 0, err
		default:
			return st.Size(), nil // damaged some other way: keep every byte for whoever repairs it
		}
	}
}

// countReader counts the bytes gzip has consumed; as an io.ByteReader it is never read ahead of.
type countReader struct {
	r *bufio.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *countReader) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.n++
	}
	return b, err
}

// appendMember adds what p holds past offset from to tmp as one gzip member, and returns how many bytes it read.
func appendMember(tmp, p string, from int64) (n int64, err error) {
	src, err := os.Open(p)
	if err != nil {
		return 0, err
	}
	defer func() { _ = src.Close() }() // read-only
	if _, err := src.Seek(from, io.SeekStart); err != nil {
		return 0, err
	}
	dst, err := os.OpenFile(tmp, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, dst.Close()) }()
	z := gzip.NewWriter(dst)
	if n, err = io.Copy(z, src); err != nil {
		return n, err
	}
	if err := z.Close(); err != nil {
		return n, err
	}
	return n, dst.Sync()
}

func removeIfThere(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// recordSum notes an archive's checksum. A new archive is appended; one that was rebuilt
// replaces its earlier line, or sha256sum -c would report an untouched file as altered.
func (w *Writer) recordSum(sum, rel string, replaces bool) error {
	if replaces {
		return w.rewriteSums(map[string]string{rel: sum})
	}
	w.sumMu.Lock()
	defer w.sumMu.Unlock()
	f, err := os.OpenFile(filepath.Join(w.dir, sumsFile), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "%s  %s\n", sum, rel)
	return errors.Join(err, f.Sync(), f.Close())
}

// rewriteSums replaces the checksum of each given archive, or drops its line when the new
// checksum is empty. Of several lines for one archive only the last one is kept.
func (w *Writer) rewriteSums(change map[string]string) error {
	w.sumMu.Lock()
	defer w.sumMu.Unlock()
	p := filepath.Join(w.dir, sumsFile)
	old, err := os.ReadFile(p)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	lines := strings.Split(strings.TrimRight(string(old), "\n"), "\n")
	last := map[string]int{}
	for i, l := range lines {
		if _, rel, ok := strings.Cut(l, "  "); ok {
			last[rel] = i
		}
	}
	var b strings.Builder
	for i, l := range lines {
		_, rel, ok := strings.Cut(l, "  ")
		if _, changed := change[rel]; ok && !changed && last[rel] == i {
			b.WriteString(l + "\n")
		}
	}
	for rel, sum := range change {
		if sum != "" {
			b.WriteString(sum + "  " + rel + "\n")
		}
	}
	return replaceFile(p, b.String())
}

// replaceFile writes a small file whole or not at all.
func replaceFile(p, content string) error {
	f, err := os.OpenFile(p+".tmp", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(content)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return errors.Join(err, removeIfThere(p+".tmp"))
	}
	return os.Rename(p+".tmp", p)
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
	w.lastErr, w.lastErrAt = err, w.opt.Now()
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
	Failing bool    `json:"-"`      // a write failed within the last ten minutes: what is over is no longer a fault of the present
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

// Disk returns the counters and the disk space without looking at the files, for the health check.
func (w *Writer) Disk() Stats {
	st := Stats{Dir: w.dir, Lines: w.lines.Load(), Errors: w.errs.Load()}
	w.errMu.Lock()
	if w.lastErr != nil {
		st.LastErr, st.Failing = w.lastErr.Error(), w.opt.Now().Sub(w.lastErrAt) < 10*time.Minute
	}
	w.errMu.Unlock()
	st.Program = w.volume(w.programDir)
	st.Working = w.volume(w.workDir)
	st.Data = w.volume(filepath.Dir(w.dir))
	st.Free, st.Total, st.FreePct, st.Known = w.space(w.dir)
	st.Low = st.Known && (st.FreePct < WarnPct || (w.lowAlerted.Load() && st.FreePct < RecoverPct))
	return st
}

// walkShare bounds the time spent on counting files to one part in this many. With years of logs of
// hundreds of devices, one count takes a second, and the page asks for it again and again.
const walkShare = 50

// Stats returns the counters, the disk space, and what the archive holds. In a large archive the latter can
// be a minute old.
func (w *Writer) Stats() Stats {
	st := w.Disk()
	w.walkMu.Lock()
	defer w.walkMu.Unlock()
	if time.Now().After(w.walkNext) {
		begin := time.Now()
		w.walked = w.walk()
		if took := time.Since(begin); took > 20*time.Millisecond {
			w.walkNext = time.Now().Add(took * walkShare)
		}
	}
	st.Hosts, st.Days, st.Oldest, st.Bytes = w.walked.Hosts, w.walked.Days, w.walked.Oldest, w.walked.Bytes
	if st.LastErr == "" {
		st.LastErr = w.walked.LastErr
	}
	return st
}

func (w *Writer) walk() (st Stats) {
	days := map[string]bool{}
	hosts, err := os.ReadDir(w.dir)
	if err != nil {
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
		n, gone := 0, map[string]string{}
		for _, p := range files {
			if err := os.Remove(p); err == nil {
				n++
				if rel, err := filepath.Rel(w.dir, p); err == nil && strings.HasSuffix(p, ".gz") {
					gone[filepath.ToSlash(rel)] = ""
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				w.fail(err)
			}
		}
		if n == 0 { // cannot delete (permissions etc.); do not loop forever
			break
		}
		if len(gone) > 0 {
			if err := w.rewriteSums(gone); err != nil { // a deleted day must not read as tampering; the deletion itself is audited
				w.fail(err)
			}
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
