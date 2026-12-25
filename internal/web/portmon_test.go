package web

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/githubflyideas/logbell/internal/portmon"
)

func TestPortMonHandlers(t *testing.T) {
	s := &Server{PortMon: portmon.New(filepath.Join(t.TempDir(), "portmon.json"))}
	// Empty snapshot is a JSON list, not null.
	rec := httptest.NewRecorder()
	s.getPortMon(rec, httptest.NewRequest("GET", "/api/v1/portmon", nil))
	if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("empty snapshot: %d %s", rec.Code, rec.Body.String())
	}
	// Save one device; community comes back masked.
	body := `[{"id":"sw1","name":"core","addr":"10.0.0.1","community":"s3cret","enabled":true,"interval_sec":60,"confirm":2,"ports":[{"index":1,"name":"GE1","enabled":true,"min_mbps":50,"up_pct":50,"down_pct":50}]}]`
	rec = httptest.NewRecorder()
	s.putPortMon(rec, httptest.NewRequest("PUT", "/api/v1/portmon", strings.NewReader(body)))
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "s3cret") || !strings.Contains(rec.Body.String(), "******") {
		t.Fatalf("save/mask: %d %s", rec.Code, rec.Body.String())
	}
	// Invalid address is a validation error, not a save.
	rec = httptest.NewRecorder()
	s.putPortMon(rec, httptest.NewRequest("PUT", "/api/v1/portmon", strings.NewReader(`[{"addr":"http://bad"}]`)))
	if rec.Code != 400 {
		t.Fatalf("invalid save: %d %s", rec.Code, rec.Body.String())
	}
	// Discover with a bad address fails validation before any UDP.
	rec = httptest.NewRecorder()
	s.discoverPortMon(rec, httptest.NewRequest("POST", "/api/v1/portmon/discover", strings.NewReader(`{"addr":"http://bad"}`)))
	if rec.Code != 400 {
		t.Fatalf("invalid discover: %d %s", rec.Code, rec.Body.String())
	}
	// Nil monitor (tests / disabled) still answers sanely.
	s2 := &Server{}
	rec = httptest.NewRecorder()
	s2.getPortMon(rec, httptest.NewRequest("GET", "/api/v1/portmon", nil))
	if rec.Code != 200 {
		t.Fatalf("nil snapshot: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	s2.putPortMon(rec, httptest.NewRequest("PUT", "/api/v1/portmon", strings.NewReader(`[]`)))
	if rec.Code != 400 {
		t.Fatalf("nil save: %d", rec.Code)
	}
}

// Deleting a device must persist: the frontend saves the remaining list, and
// a refresh (GET, or a fresh Load from disk) must not bring the device back.
func TestPortMonDeletePersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "portmon.json")
	s := &Server{PortMon: portmon.New(path)}
	put := func(body string) string {
		t.Helper()
		rec := httptest.NewRecorder()
		s.putPortMon(rec, httptest.NewRequest("PUT", "/api/v1/portmon", strings.NewReader(body)))
		if rec.Code != 200 {
			t.Fatalf("put %s: %d %s", body, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	get := func() string {
		t.Helper()
		rec := httptest.NewRecorder()
		s.getPortMon(rec, httptest.NewRequest("GET", "/api/v1/portmon", nil))
		if rec.Code != 200 {
			t.Fatalf("get: %d %s", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	put(`[{"id":"sw1","name":"core","addr":"10.0.0.1","community":"public","enabled":true,"interval_sec":60,"confirm":2,"ports":[{"index":1,"name":"GE1","enabled":true}]},
		{"id":"sw2","name":"edge","addr":"10.0.0.2","community":"public","enabled":true,"interval_sec":60,"confirm":2,"ports":[{"index":1,"name":"GE1","enabled":true}]}]`)
	// delete sw1 the way the UI does: PUT the remaining devices
	put(`[{"id":"sw2","name":"edge","addr":"10.0.0.2","community":"******","enabled":true,"interval_sec":60,"confirm":2,"ports":[{"index":1,"name":"GE1","enabled":true}]}]`)
	if body := get(); strings.Contains(body, "sw1") || !strings.Contains(body, "sw2") {
		t.Fatalf("deleted device came back on refresh: %s", body)
	}
	// delete the last one too, then reload from disk like a restart
	put(`[]`)
	if body := get(); strings.TrimSpace(body) != "[]" {
		t.Fatalf("last device came back on refresh: %s", body)
	}
	fresh := portmon.New(path)
	if err := fresh.Load(); err != nil {
		t.Fatal(err)
	}
	if got := fresh.Snapshot(); len(got) != 0 {
		t.Fatalf("deleted devices came back after reload: %+v", got)
	}
	// the delete button itself must save, not only take the device off the page
	js := asset(t, "app.js")
	i := strings.Index(js, "async function delPortDev")
	j := strings.Index(js[i:], "async function addPortDev")
	if i < 0 || j < 0 || !strings.Contains(js[i:i+j], "savePorts(ds=>ds.filter(") {
		t.Fatal("delPortDev must PUT the remaining devices so the delete persists")
	}
}

// Delete-then-re-add of the same switch must not lose the saved ports or
// the typed community: the form keeps the community (clearing only it sent
// public and timed out), the delete confirmation warns how many saved
// ports go with the device, and re-adding the same address in the same
// session restores their settings.
func TestPortMonDeleteReaddFrontend(t *testing.T) {
	js := asset(t, "app.js")
	if strings.Contains(js, "$('pm_comm').value=''") {
		t.Fatal("discover must not clear the typed community while keeping name/address")
	}
	for _, want := range []string{"pmRememberDeleted", "pmDeleted.get(pmAddrKey(addr,port))", "port settings saved before deletion", "are deleted too", "cannot be restored"} {
		if !strings.Contains(js, want) {
			t.Fatalf("app.js missing %q", want)
		}
	}
}

// The port page is a device list plus an editor. One port is saved in its
// row, all changes together below, and the page stays where it is; what is
// deleted is asked about and gone at once. A monitored port is edited where
// it is listed.
func TestPortMonListEditorFlowFrontend(t *testing.T) {
	js := asset(t, "app.js")
	for _, want := range []string{"pmListHtml", "pmEditDev", "pmBack", "pmSavePort", "pmUndoPort", "pmSaveAll", "pmDiscard", "pmDelPort", "pmDelStopped", "Ticked ports are monitored.",
		"PM_EDIT=nd", "monEdit", "monForm", "monDelPort", "Delete monitored port"} {
		if !strings.Contains(js, want) {
			t.Fatalf("app.js missing %q", want)
		}
	}
}

// Default UI language is English and never follows the system language;
// only a manual switch is remembered.
func TestDefaultLanguageEnglishFrontend(t *testing.T) {
	js := asset(t, "i18n.js")
	if strings.Contains(js, "navigator.language") {
		t.Fatal("UI language must not follow the system language")
	}
	for _, want := range []string{`hasOwnProperty.call(LANGS,lang))lang="en"`, "logbell.lang.manual"} {
		if !strings.Contains(js, want) {
			t.Fatalf("i18n.js missing %q", want)
		}
	}
}

// Pausing a monitored port from the page is a PUT with paused:true on
// that port; it must come back on GET with its settings intact, and
// resuming is the same PUT with the flag gone.
func TestPortMonPausedRoundTrip(t *testing.T) {
	s := &Server{PortMon: portmon.New(filepath.Join(t.TempDir(), "portmon.json"))}
	put := func(body string) string {
		t.Helper()
		rec := httptest.NewRecorder()
		s.putPortMon(rec, httptest.NewRequest("PUT", "/api/v1/portmon", strings.NewReader(body)))
		if rec.Code != 200 {
			t.Fatalf("put: %d %s", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	body := put(`[{"id":"sw1","name":"core","addr":"10.0.0.1","community":"public","enabled":true,"interval_sec":60,"confirm":2,"ports":[{"index":1,"name":"GE1","tag":"uplink","enabled":true,"paused":true,"min_mbps":50},{"index":2,"name":"GE2","enabled":true}]}]`)
	if !strings.Contains(body, `"paused":true`) || !strings.Contains(body, `"tag":"uplink"`) {
		t.Fatalf("paused port did not round-trip: %s", body)
	}
	rec := httptest.NewRecorder()
	s.getPortMon(rec, httptest.NewRequest("GET", "/api/v1/portmon", nil))
	if !strings.Contains(rec.Body.String(), `"paused":true`) {
		t.Fatalf("GET lost the paused flag: %s", rec.Body.String())
	}
	body = put(`[{"id":"sw1","name":"core","addr":"10.0.0.1","community":"******","enabled":true,"interval_sec":60,"confirm":2,"ports":[{"index":1,"name":"GE1","tag":"uplink","enabled":true,"min_mbps":50},{"index":2,"name":"GE2","enabled":true}]}]`)
	if strings.Contains(body, `"paused"`) {
		t.Fatalf("resumed port still carries the flag: %s", body)
	}
}
