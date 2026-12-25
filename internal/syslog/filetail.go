package syslog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// FileWatchStatus describes the live runtime state of local rsyslog file watching.
type FileWatchStatus struct {
	Oversized int64     `json:"oversized"`
	Enabled   bool      `json:"enabled"`
	Patterns  []string  `json:"patterns"`
	Files     int       `json:"files"`
	Lines     int64     `json:"lines"`
	LastRead  time.Time `json:"last_read,omitempty"`
	LastError string    `json:"last_error,omitempty"`
}

type fileOffset struct {
	Skipping bool      `json:"skipping,omitempty"` // skipping the rest of an overlong line until the newline
	ID       fileID    `json:"id"`
	Offset   int64     `json:"offset"`
	LastSeen time.Time `json:"last_seen"`
}

type tailState struct {
	Files map[string]fileOffset `json:"files"`
	// Patterns are the watched paths whose existing files have all been recorded. After a restart with the same
	// paths, a file that is not in Files was created while Logbell was down and is read from its beginning.
	Patterns []string `json:"patterns,omitempty"`
}

// FileTailer tracks rsyslog log files spread over multiple directories, with globs (including **),
// logrotate (rename/create and copytruncate) and resume-from-offset support, zero extra dependencies.
type FileTailer struct {
	oversized int64
	saveError string // offset write failure (cleared after a successful retry)
	loadError string // offset corrupt/unreadable: pause scanning, never silently reread from head or tail

	pipe      *Pipeline
	statePath string
	pollEvery time.Duration

	mu        sync.Mutex
	enabled   bool
	patterns  []string
	seeded    bool   // first-scan flag: existing files start at the end, files created later start at the beginning
	gen       uint64 // Reload generation, so concurrent scans do not overwrite seeded
	dirty     bool
	state     tailState
	byID      map[fileID]tracked // files as recorded before this scan; only used by the scanning goroutine
	filesCnt  int
	linesCnt  int64
	lastRead  time.Time
	lastError string
	wake      chan struct{}
}

// NewFileTailer creates a file tailer. statePath persists offsets (may be empty, memory only).
func NewFileTailer(pipe *Pipeline, statePath string) *FileTailer {
	t := &FileTailer{
		pipe:      pipe,
		statePath: statePath,
		pollEvery: time.Second,
		state:     tailState{Files: map[string]fileOffset{}},
		wake:      make(chan struct{}, 1),
	}
	t.loadState()
	return t
}

// Reload hot-updates the watch toggle and path list without restarting the service.
func (t *FileTailer) Reload(enabled bool, patterns []string) {
	clean := make([]string, 0, len(patterns))
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p != "" {
			clean = append(clean, p)
		}
	}
	t.mu.Lock()
	t.enabled = enabled
	t.patterns = clean
	t.seeded = enabled && len(clean) > 0 && slices.Equal(t.state.Patterns, clean)
	t.gen++
	if !enabled {
		if t.state.Patterns != nil { // what is written while watching is off is not wanted later
			t.state.Patterns, t.dirty = nil, true
		}
		t.filesCnt = 0
		t.lastError = ""
	}
	t.mu.Unlock()
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

// Status returns a snapshot of the current file-watching runtime state.
func (t *FileTailer) Status() FileWatchStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	pats := append([]string{}, t.patterns...)
	// Show all simultaneous errors together, none overwriting another: corrupt checkpoint, checkpoint write failure, scan error.
	var errs []string
	for _, e := range []string{t.loadError, t.saveError, t.lastError} {
		if e != "" {
			errs = append(errs, e)
		}
	}
	return FileWatchStatus{
		Oversized: t.oversized,
		Enabled:   t.enabled,
		Patterns:  pats,
		Files:     t.filesCnt,
		Lines:     t.linesCnt,
		LastRead:  t.lastRead,
		LastError: strings.Join(errs, "; "),
	}
}

// Run blocks running the tail loop until ctx is cancelled, flushing offsets to disk before exit.
func (t *FileTailer) Run(ctx context.Context) {
	tick := time.NewTicker(t.pollEvery)
	saveTick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	defer saveTick.Stop()

	t.scanOnce(ctx)
	for {
		select {
		case <-ctx.Done():
			t.saveStateIfDirty()
			return
		case <-t.wake:
			t.scanOnce(ctx)
		case <-tick.C:
			t.scanOnce(ctx)
		case <-saveTick.C:
			t.saveStateIfDirty()
		}
	}
}

func (t *FileTailer) scanOnce(ctx context.Context) {
	t.mu.Lock()
	enabled := t.enabled
	patterns := append([]string{}, t.patterns...)
	seeded := t.seeded
	gen := t.gen
	loadErr := t.loadError
	t.mu.Unlock()

	if !enabled || len(patterns) == 0 || loadErr != "" {
		return
	}

	files, errMsg := expandPatterns(patterns)
	now := time.Now()
	var linesRead int64
	// Collect all distinct scan errors this round and show them together; reporting only the first hides the rest.
	var errMsgs []string
	seenErr := map[string]bool{}
	addErr := func(s string) {
		if s != "" && !seenErr[s] {
			seenErr[s] = true
			errMsgs = append(errMsgs, s)
		}
	}
	addErr(errMsg)

	t.indexByID()
	for _, path := range t.withRotations(files) {
		if ctx.Err() != nil {
			break
		}
		n, err := t.tailFile(ctx, path, !seeded, now)
		if err != nil {
			addErr(err.Error())
		}
		linesRead += n
	}
	errMsg = strings.Join(errMsgs, "; ")

	t.mu.Lock()
	if t.gen == gen && ctx.Err() == nil {
		t.seeded = true
		if !slices.Equal(t.state.Patterns, patterns) {
			t.state.Patterns, t.dirty = patterns, true
		}
	}
	t.filesCnt = len(files)
	t.lastError = errMsg
	if linesRead > 0 {
		t.linesCnt += linesRead
		t.lastRead = now
	}
	t.mu.Unlock()
}

func (t *FileTailer) tailFile(ctx context.Context, path string, seekEOF bool, now time.Time) (int64, error) {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return 0, err
	}
	id, hasID := fileIdentity(fi)
	size := fi.Size()

	t.mu.Lock()
	rec, known := t.state.Files[path]
	t.mu.Unlock()

	skipping := rec.Skipping
	var offset int64
	switch {
	case !known || (hasID && rec.ID != id):
		skipping = false
		// A new file, or logrotate rename/create: read it from the start, unless it is one read before under another name.
		if was, ok := t.renamedFrom(path, id, size); hasID && ok {
			offset, skipping = was.Offset, was.Skipping
		} else if !known && seekEOF {
			offset = size
		}
	case size < rec.Offset:
		skipping = false
		// logrotate copytruncate: file truncated, read from 0
		offset = 0
	default:
		offset = rec.Offset
	}

	var readLines, oversized int64
	var submitErr error
	if size > offset {
		f, err := os.Open(path)
		if err != nil {
			return 0, err
		}
		opened, statErr := f.Stat()
		if statErr != nil || !os.SameFile(fi, opened) {
			_ = f.Close() // read-only; the "file changed" error below is what matters
			return 0, fmt.Errorf("file changed while opening %s", path)
		}
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			_ = f.Close() // read-only; the Seek error is returned
			return 0, err
		}
		data, err := io.ReadAll(io.LimitReader(f, 8<<20)) // at most 8MB per pass, to prevent sudden memory growth
		_ = f.Close()                                     // read-only; the read error is checked next
		if err != nil {
			return 0, err
		}
		// Advance only to a newline so half-written rsyslog lines are not truncated; a line with no newline in its first 8MiB
		// is skipped whole and counted, and its remaining fragments are not delivered as separate logs.
		src := sourceFromPath(path)
		for len(data) > 0 && ctx.Err() == nil {
			i := bytes.IndexByte(data, '\n')
			if i < 0 {
				// Keep ordinary partial lines. Once over limit, discard through LF,
				// including across restarts, so a suffix cannot become a false event.
				if skipping || len(data) == 8<<20 {
					if !skipping {
						oversized++
					}
					skipping = true
					offset += int64(len(data))
				}
				break
			}
			line := bytes.TrimRight(data[:i], "\r")
			if !skipping && len(line) > 0 {
				if t.pipe != nil && !t.pipe.Line(line, src, "file", now, true) {
					submitErr = io.ErrClosedPipe
					break
				}
				readLines++
			}
			skipping = false
			offset += int64(i + 1)
			data = data[i+1:]
		}
	}

	t.mu.Lock()
	t.oversized += oversized
	changed := !known || rec.Skipping != skipping || rec.Offset != offset || (hasID && rec.ID != id)
	t.state.Files[path] = fileOffset{Skipping: skipping, ID: id, Offset: offset, LastSeen: now}
	if changed {
		t.dirty = true
	}
	t.mu.Unlock()
	return readLines, submitErr
}

// tracked is a recorded file together with the name it had.
type tracked struct {
	fileOffset
	path string
}

func (t *FileTailer) indexByID() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.byID = make(map[fileID]tracked, len(t.state.Files))
	for p, r := range t.state.Files {
		if old, ok := t.byID[r.ID]; !ok || r.LastSeen.After(old.LastSeen) {
			t.byID[r.ID] = tracked{r, p}
		}
	}
}

// renamedFrom finds how far a file was read before it was rotated to path. When a directory is watched, the
// rotated file matches too (a.log.2, or a.log-20261225 with logrotate's dateext) and would be read again whole.
// The file system reuses the identity of deleted files, so the name must be a rotated form of the earlier one.
func (t *FileTailer) renamedFrom(path string, id fileID, size int64) (tracked, bool) {
	was, ok := t.byID[id]
	return was, ok && was.path != path && size >= was.Offset && rotatedName(filepath.Base(was.path), filepath.Base(path))
}

// rotatedName reports whether a file called from can have become to by rotation: a.log or a.log.1 to a.log.2, a.log-20261225 or a-20261225.log.
func rotatedName(from, to string) bool {
	for _, stem := range []string{strings.TrimRight(from, "0123456789"), from} {
		stem = strings.TrimRight(stem, ".-_")
		for _, s := range []string{stem, strings.TrimSuffix(stem, filepath.Ext(stem))} {
			if rest, ok := strings.CutPrefix(to, s); ok && s != "" && len(rest) > 1 && strings.IndexByte(".-_", rest[0]) >= 0 &&
				rest[1] >= '0' && rest[1] <= '9' && to != from {
				return true
			}
		}
	}
	return false
}

func (t *FileTailer) loadState() {
	if t.statePath == "" {
		return
	}
	b, err := os.ReadFile(t.statePath)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var st tailState
	if err == nil {
		err = json.Unmarshal(b, &st)
	}
	if err == nil && st.Files == nil {
		err = errors.New("missing files map")
	}
	if err == nil {
		for _, rec := range st.Files {
			if rec.Offset < 0 {
				err = errors.New("negative file offset")
				break
			}
		}
	}
	if err != nil {
		// A corrupt/unreadable checkpoint must not silently pass as none: pause scanning and show the error;
		// fix or restore file_offsets.json and restart; deleting it makes the first scan start at end of file.
		t.loadError = fmt.Sprintf("file watcher paused: %s: %v", t.statePath, err)
		return
	}
	t.state = st
}

func (t *FileTailer) saveStateIfDirty() {
	if t.statePath == "" {
		return
	}
	t.mu.Lock()
	if !t.dirty {
		t.mu.Unlock()
		return
	}
	cutoff := time.Now().Add(-7 * 24 * time.Hour)
	cp := tailState{Files: make(map[string]fileOffset, len(t.state.Files)), Patterns: t.state.Patterns}
	for k, v := range t.state.Files {
		if v.LastSeen.IsZero() || v.LastSeen.After(cutoff) {
			cp.Files[k] = v
		}
	}
	// Run serializes scanning and saving. Keep dirty set until replacement succeeds.
	t.mu.Unlock()
	b, err := json.Marshal(cp)
	tmp := t.statePath + ".tmp"
	if err == nil {
		err = os.MkdirAll(filepath.Dir(t.statePath), 0o750)
	}
	if err == nil {
		err = os.WriteFile(tmp, b, 0o600)
	}
	if err == nil {
		err = os.Rename(tmp, t.statePath)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil {
		t.saveError = "file checkpoint: " + err.Error()
		return
	}
	t.state.Files = cp.Files
	t.dirty = !slices.Equal(t.state.Patterns, cp.Patterns) // changed on the settings page while the file was written
	t.saveError = ""
}

var skipExt = map[string]bool{
	".gz": true, ".bz2": true, ".xz": true, ".zst": true, ".zip": true,
	".tar": true, ".tgz": true, ".7z": true, ".lz4": true, ".tmp": true,
	".swp": true, ".bak": true,
}

func isWatchableFile(path string) bool {
	base := filepath.Base(path)
	if base == "" || strings.HasPrefix(base, ".") || base == "SHA256SUMS" {
		return false
	}
	ext := strings.ToLower(filepath.Ext(base))
	return !skipExt[ext]
}

// expandPatterns expands directories, plain globs and ** recursive globs.
func expandPatterns(patterns []string) ([]string, string) {
	seen := map[string]bool{}
	var out []string
	var errMsg string

	for _, rawPat := range patterns {
		if rawPat == "~" || strings.HasPrefix(rawPat, "~/") {
			if home, herr := os.UserHomeDir(); herr == nil {
				rawPat = filepath.Join(home, strings.TrimPrefix(rawPat, "~"))
			}
		}
		pat := filepath.Clean(rawPat)
		if info, err := os.Stat(pat); err == nil && info.IsDir() {
			_ = filepath.WalkDir(pat, func(p string, d os.DirEntry, err error) error { // the callback records the first error in errMsg and never stops the walk
				if err != nil {
					if errMsg == "" {
						errMsg = err.Error()
					}
					if d != nil && d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				if d.IsDir() {
					return nil
				}
				if isWatchableFile(p) && !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
				return nil
			})
			continue
		}
		if strings.Contains(pat, "**") {
			root := pat
			if i := strings.Index(pat, "**"); i >= 0 {
				root = filepath.Dir(pat[:i])
				if root == "." && !strings.HasPrefix(pat, ".") {
					root = "."
				}
			}
			// back up to the root prefix without globs
			for strings.ContainsAny(root, "*?[") {
				parent := filepath.Dir(root)
				if parent == root {
					break
				}
				root = parent
			}
			_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error { // the callback records the first error in errMsg and never stops the walk
				if err != nil {
					if errMsg == "" {
						errMsg = err.Error()
					}
					if d != nil && d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				if d.IsDir() {
					return nil
				}
				if matchDoublestar(pat, p) && isWatchableFile(p) && !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
				return nil
			})
			continue
		}
		matches, err := filepath.Glob(pat)
		if err != nil {
			if errMsg == "" {
				errMsg = err.Error()
			}
			continue
		}
		for _, m := range matches {
			fi, err := os.Stat(m)
			if err != nil || fi.IsDir() {
				continue
			}
			if isWatchableFile(m) && !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	sort.Strings(out)
	return out, errMsg
}

// matchDoublestar matches paths containing **.
func matchDoublestar(pattern, path string) bool {
	pSegs := strings.Split(filepath.ToSlash(filepath.Clean(pattern)), "/")
	sSegs := strings.Split(filepath.ToSlash(filepath.Clean(path)), "/")
	return matchSegs(pSegs, sSegs)
}

func matchSegs(pat, str []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			if len(pat) == 1 {
				return true
			}
			for i := 0; i <= len(str); i++ {
				if matchSegs(pat[1:], str[i:]) {
					return true
				}
			}
			return false
		}
		if len(str) == 0 {
			return false
		}
		ok, err := filepath.Match(pat[0], str[0])
		if err != nil || !ok {
			return false
		}
		pat, str = pat[1:], str[1:]
	}
	return len(str) == 0
}

// sourceFromPath recovers the device source from a file path as far as possible (IP first, then directory or file name).
func sourceFromPath(path string) string {
	clean := filepath.ToSlash(filepath.Clean(path))
	segs := strings.Split(clean, "/")
	// stripBase strips rotation suffix and extension: edge-fw1.log.1 → edge-fw1,
	// 10.1.2.3.log.1 → 10.1.2.3 (a bare IP must not lose its last octet as an "extension").
	stripBase := func(name string) string {
		if dot := strings.LastIndexByte(name, '.'); dot > 0 {
			suf := name[dot+1:]
			allDigit := len(suf) > 0
			for j := 0; j < len(suf); j++ {
				if suf[j] < '0' || suf[j] > '9' {
					allDigit = false
					break
				}
			}
			if allDigit {
				name = name[:dot]
			}
		}
		if ip := net.ParseIP(name); ip != nil {
			return ip.String()
		}
		return strings.TrimSuffix(name, filepath.Ext(name))
	}
	for i := len(segs) - 1; i >= 0; i-- {
		s := segs[i]
		if i == len(segs)-1 {
			s = stripBase(s)
		}
		if ip := net.ParseIP(s); ip != nil {
			return ip.String()
		}
	}
	if len(segs) >= 2 {
		dir := segs[len(segs)-2]
		switch strings.ToLower(dir) {
		case "", ".", "log", "logs", "syslog", "rsyslog", "remote", "var":
		default:
			return dir
		}
	}
	base := stripBase(filepath.Base(path))
	if base != "" {
		return base
	}
	return "file"
}

// withRotations drains a conventional rename to path.1 even if the original
// pattern only matches path. Verify identity before inheriting an offset.
func (t *FileTailer) withRotations(files []string) []string {
	var extra []string
	seen := make(map[string]bool, len(files))
	for _, path := range files {
		seen[path] = true
	}
	for _, path := range files {
		t.mu.Lock()
		rec, known := t.state.Files[path]
		rotated := path + ".1"
		prev, tracked := t.state.Files[rotated]
		t.mu.Unlock()
		if !known {
			continue
		}
		fi, err := os.Stat(path)
		if err != nil {
			continue
		}
		id, ok := fileIdentity(fi)
		if !ok {
			continue
		}
		changed := rec.ID != id
		if !changed && (!tracked || seen[rotated]) {
			continue
		}
		old, err := os.Lstat(rotated)
		if err != nil || !old.Mode().IsRegular() {
			continue
		}
		oldID, ok := fileIdentity(old)
		if !ok || oldID == id {
			continue
		}
		if changed && oldID == rec.ID {
			if !tracked || prev.ID != oldID || prev.Offset < rec.Offset {
				prev = rec
				t.mu.Lock()
				t.state.Files[rotated] = prev
				t.dirty = true
				t.mu.Unlock()
			}
		} else if !tracked || oldID != prev.ID {
			continue
		}
		if !seen[rotated] && old.Size() > prev.Offset {
			extra = append(extra, rotated)
		}
	}
	return append(extra, files...)
}
