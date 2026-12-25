package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/portmon"
	"github.com/githubflyideas/logbell/internal/secret"
)

// Upgrade compatibility is a hard requirement: a new version must open the previous release's data directory directly,
// swapping only the binary, with all data intact.
//
// testdata/upgrade/<version>/ is the data directory (data/) that release generated itself,
// plus what it saw through the API at the time (expect.json). Samples are frozen once committed:
// never edit them to make code pass; changes need a separate commit and review. Add one per release;
// see testdata/upgrade/README.md for how.

type upgradeExpect struct {
	Version       string            `json:"version"`
	AdminPassword string            `json:"admin_password"`
	Users         map[string]string `json:"users"`
	AuditRecords  int               `json:"audit_records"`
	API           map[string]any    `json:"api"`
}

// These fields vary with time or runtime state by nature; they are not "data", so comparison skips them.
var upgradeVolatile = map[string]bool{
	"last_login":    true, // changes on every login
	"count_24h":     true, // log source: count in the last 24 hours
	"silent":        true, // log source: silence state judged at the current time
	"effective_min": true, // log source: silence threshold derived from the log arrival rhythm
	"last_poll":     true, // SNMP device: most recent poll
	"ports":         true, // SNMP device: port count at most recent poll
}

// windowed lists are views over a sliding time window, not stored data: /api/v1/sources lists the sources
// heard in the last 7 days. Once a sample's logs are older than that the list is legitimately empty, so
// the comparison checks it is still a list and compares the entries only while the sample is inside the window.
// The logs themselves are compared through the log endpoints, which have no window.
var windowed = map[string]time.Duration{
	"/api/v1/sources": 7 * 24 * time.Hour,
}

// outsideWindow reports whether every expected entry's last_seen is older than the window.
func outsideWindow(want any, window time.Duration) bool {
	items, ok := want.([]any)
	if !ok || len(items) == 0 {
		return false
	}
	for _, it := range items {
		m, _ := it.(map[string]any)
		s, _ := m["last_seen"].(string)
		at, err := time.Parse(time.RFC3339Nano, s)
		if err != nil || time.Since(at) < window-time.Hour {
			return false
		}
	}
	return true
}

func TestUpgradeFromReleases(t *testing.T) {
	dirs, err := filepath.Glob(filepath.Join("testdata", "upgrade", "v*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) == 0 {
		t.Skip("no release since the v3.0.0 baseline yet; the release workflow requires the fixtures that follow it")
	}
	for _, dir := range dirs {
		t.Run(filepath.Base(dir), func(t *testing.T) { checkUpgrade(t, dir) })
	}
}

func checkUpgrade(t *testing.T, dir string) {
	raw, err := os.ReadFile(filepath.Join(dir, "expect.json"))
	if err != nil {
		t.Fatal(err)
	}
	var exp upgradeExpect
	if err := json.Unmarshal(raw, &exp); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(t.TempDir(), "data")
	if err := copyTree(filepath.Join(dir, "data"), data); err != nil {
		t.Fatal(err)
	}

	// As in a user upgrade: same data directory, start the new program on it.
	// -retention 0: sample logs are from the day they were generated and must not be pruned by age.
	var logs syncLog
	old := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(old)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready, done := make(chan string, 1), make(chan error, 1)
	go func() {
		done <- run(ctx, []string{"-web", "127.0.0.1:0", "-syslog", "127.0.0.1:0", "-data", data,
			"-tls", "off", "-retention", "0"}, io.Discard, func(a string) { ready <- a })
	}()
	var base string
	select {
	case a := <-ready:
		base = "http://" + a
	case err := <-done:
		t.Fatalf("new version cannot open %s data directory: %v\n%s", exp.Version, err, logs.String())
	case <-time.After(30 * time.Second):
		t.Fatal("new version startup timed out")
	}
	var stopOnce sync.Once
	stop := func() { stopOnce.Do(func() { cancel(); <-done }) }
	defer stop()
	if strings.Contains(logs.String(), "temporary password") {
		t.Errorf("new version did not recognize the existing account and created another initial admin:\n%s", logs.String())
	}

	admin := upgradeLogin(t, base, "admin", exp.AdminPassword)
	for user, pw := range exp.Users {
		upgradeLogin(t, base, user, pw)
	}
	for path, want := range exp.API {
		if path == "/api/v1/sources" {
			if want = recentSources(want, time.Now()); want == nil {
				continue // every fixture source is older than the window
			}
		}
		if strings.HasPrefix(path, "/api/v1/incidents") {
			agedIncidents(want, time.Now())
		}
		got := upgradeGet(t, admin, base+path)
		if w, ok := windowed[path]; ok && outsideWindow(want, w) {
			if _, isList := got.([]any); !isList {
				t.Errorf("%s: was a list before upgrade, is %s after", path, short(got))
			}
			continue
		}
		var errs []string
		upgradeContains(got, want, path, &errs)
		for i, e := range errs {
			if i == 8 {
				t.Errorf("... %d mismatches in total", len(errs))
				break
			}
			t.Error(e)
		}
	}
	verify, _ := upgradeGet(t, admin, base+"/api/v1/audit/verify").(map[string]any)
	if verify["ok"] != true {
		t.Errorf("audit hash chain verification failed: %v", verify)
	}
	if n, _ := verify["count"].(float64); int(n) < exp.AuditRecords {
		t.Errorf("audit records lost: %d before upgrade, %v after", exp.AuditRecords, verify["count"])
	}
	stop() // after shutdown, background compression of old archives has finished; then check
	checkArchiveKept(t, filepath.Join(dir, "data", "hosts"), filepath.Join(data, "hosts"))
	checkPortMonSealed(t, filepath.Join(dir, "data", "portmon.json"), filepath.Join(data, "portmon.json"))
}

// checkPortMonSealed: SNMP credentials of an old version are not in plaintext on disk after the upgrade,
// and still open, with the upgraded data directory's own key, to the original values.
func checkPortMonSealed(t *testing.T, before, after string) {
	t.Helper()
	raw, err := os.ReadFile(before)
	if os.IsNotExist(err) {
		return // the fixture's version had no SNMP probe data
	}
	if err != nil {
		t.Fatal(err)
	}
	var old []portmon.DeviceConfig
	if err := json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	now, err := os.ReadFile(after)
	if err != nil {
		t.Fatalf("portmon.json gone after upgrade: %v", err)
	}
	pm := portmon.New(after)
	if err := pm.Load(); err != nil {
		t.Fatalf("upgraded portmon.json does not load: %v", err)
	}
	// Releases from 3.0.0 on seal credentials themselves: open them with the key the fixture carries,
	// so that the comparison is between the credentials, not between their stored forms.
	for _, d := range old {
		for _, p := range []*string{&d.Community, &d.V3AuthPass, &d.V3PrivPass} {
			if !secret.Sealed(*p) {
				continue
			}
			box, err := secret.Load(filepath.Dir(before))
			if err != nil {
				t.Fatal(err)
			}
			if *p, err = box.Open(*p); err != nil {
				t.Fatalf("the fixture's own SNMP credential of %s does not open: %v", d.Addr, err)
			}
		}
		for _, v := range []string{d.Community, d.V3AuthPass, d.V3PrivPass} {
			if v != "" && !secret.Sealed(v) && strings.Contains(string(now), `"`+v+`"`) {
				t.Errorf("SNMP credential of %s still in plaintext after upgrade", d.Addr)
			}
		}
		got := pm.ResolveCredentials(d.ID, d.Addr, d.Port, portmon.Credentials{Version: d.SNMPVersion})
		if got.Community != d.Community || got.AuthPass != d.V3AuthPass || got.PrivPass != d.V3PrivPass {
			t.Errorf("SNMP credentials of %s changed across the upgrade", d.Addr)
		}
	}
}

// checkArchiveKept: every line of the verbatim archives left by the old version (hosts/<IP>/<date>.log[.gz]) is still there after upgrade.
// The new version may compress legacy .log files to .log.gz, so compare decompressed content, not filenames byte for byte.
func checkArchiveKept(t *testing.T, before, after string) {
	t.Helper()
	for _, e := range archiveMissing(before, after) {
		t.Error(e)
	}
}

func archiveMissing(before, after string) []string {
	var errs []string
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			return ""
		}
		if strings.HasSuffix(p, ".gz") {
			z, err := gzip.NewReader(bytes.NewReader(b))
			if err != nil {
				return ""
			}
			b, _ = io.ReadAll(z)
		}
		return string(b)
	}
	files, _ := filepath.Glob(filepath.Join(before, "*", "*.log*"))
	for _, f := range files {
		rel, _ := filepath.Rel(before, f)
		base := strings.TrimSuffix(filepath.Join(after, rel), ".gz")
		now := read(base) + read(base+".gz")
		for _, line := range strings.SplitAfter(read(f), "\n") {
			if line != "" && !strings.Contains(now, line) {
				errs = append(errs, fmt.Sprintf("archive %s is missing a line after upgrade: %q", rel, line))
				break
			}
		}
	}
	return errs
}

func upgradeLogin(t *testing.T, base, user, pw string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 20 * time.Second}
	body, _ := json.Marshal(map[string]string{"user": user, "password": pw})
	resp, err := c.Post(base+"/api/v1/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("%s cannot log in with the original password after upgrade: %d %s", user, resp.StatusCode, b)
	}
	return c
}

func upgradeGet(t *testing.T, c *http.Client, url string) any {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d %s", url, resp.StatusCode, b)
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	return v
}

// recentSources drops the sources that the current time has moved out of the
// source list's window. The list shows only sources heard from in the last
// seven days (store.Sources), so a fixture source last seen more than seven
// days ago is absent by design, not lost: its logs are still compared through
// /api/v1/logs. Without this the test began failing seven days after each
// fixture was made. A margin of one hour keeps a source near the edge from
// flapping between runs.
func recentSources(want any, now time.Time) any {
	list, ok := want.([]any)
	if !ok {
		return want
	}
	cutoff := now.AddDate(0, 0, -7).Add(time.Hour)
	keep := []any{}
	for _, e := range list {
		m, _ := e.(map[string]any)
		seen, _ := m["last_seen"].(string)
		if t, err := time.Parse(time.RFC3339Nano, seen); err == nil && t.Before(cutoff) {
			continue
		}
		keep = append(keep, e)
	}
	if len(keep) == 0 {
		return nil
	}
	return keep
}

// agedIncidents drops the state of the open incidents that nothing was heard of for almost a day.
// The program closes those by design (store.CloseQuiet), so a fixture's open incidents end once it is
// a day old. The incident itself, with everything else about it, must still be there. An acknowledgement
// for good is kept apart from the incident and is compared through /api/v1/handling.
func agedIncidents(want any, now time.Time) {
	m, _ := want.(map[string]any)
	list, _ := m["incidents"].([]any)
	for _, e := range list {
		in, _ := e.(map[string]any)
		seen, _ := in["last_seen"].(string)
		at, err := time.Parse(time.RFC3339Nano, seen)
		if err == nil && in["state"] != "resolved" && now.Sub(at) > 23*time.Hour {
			delete(in, "state")
			delete(in, "version") // counts the changes of state
		}
	}
}

// upgradeContains: everything visible before upgrade must still be there after. The new version may add fields and records.
func upgradeContains(got, want any, path string, errs *[]string) {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			*errs = append(*errs, fmt.Sprintf("%s: was an object before upgrade, is %s after", path, short(got)))
			return
		}
		for k, wv := range w {
			if !upgradeVolatile[k] {
				upgradeContains(g[k], wv, path+"."+k, errs)
			}
		}
	case []any:
		g, ok := got.([]any)
		if !ok {
			*errs = append(*errs, fmt.Sprintf("%s: was a list before upgrade, is %s after", path, short(got)))
			return
		}
		for i, wv := range w {
			found := false
			for _, gv := range g {
				var e []string
				if upgradeContains(gv, wv, "", &e); len(e) == 0 {
					found = true
					break
				}
			}
			if !found {
				*errs = append(*errs, fmt.Sprintf("%s[%d] not found after upgrade: %s", path, i, short(wv)))
			}
		}
	default:
		if gs, ok1 := got.(string); ok1 {
			if ws, ok2 := want.(string); ok2 {
				if gt, err1 := time.Parse(time.RFC3339Nano, gs); err1 == nil {
					if wt, err2 := time.Parse(time.RFC3339Nano, ws); err2 == nil && gt.Equal(wt) {
						return
					}
				}
			}
		}
		if !reflect.DeepEqual(got, want) {
			*errs = append(*errs, fmt.Sprintf("%s: %s before upgrade, %s after", path, short(want), short(got)))
		}
	}
}

func short(v any) string {
	b, _ := json.Marshal(v)
	if len(b) > 200 {
		return string(b[:200]) + "…"
	}
	return string(b)
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o700)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, 0o600)
	})
}

type syncLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncLog) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncLog) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
