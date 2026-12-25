package web

import (
	"strings"
	"testing"
)

// The monitored-ports page, run-mode column and log hit fields are part of
// the shipped surface: nav-linked, sortable, and present in the detail.
func TestMonitoredPortsAndRuleModeSurface(t *testing.T) {
	html := asset(t, "index.html")
	for _, want := range []string{`href="#monitored"`, `id="p-monitored"`, `id="mon_q"`, `id="mon_dev"`, `id="mon_status"`, `id="monTbl"`, `id="monFail"`} {
		if !strings.Contains(html, want) {
			t.Fatalf("index.html missing %s", want)
		}
	}
	js := asset(t, "app.js")
	for _, want := range []string{
		"th('mode','Mode')", "case 'mode':", "MODE_SHORT[ruleModeOf(x)]",
		"Rule matched", "Matched rule ID", "Rule run mode", "matchFieldsHtml", "matchIdsHtml", "matchModesHtml",
		"source:m.source", "retryMatch", "Rule check failed:",
		"loadMonitored", "renderMonitored", "monSort", "Monitored {1} ports",
		// Where a rate is missing the page says why: once in the band of a
		// device that cannot be read, otherwise in the cell or its tooltip.
		"rateCell", "portState", "No SNMP data", "Waiting for first poll", "Device returned no counter", "Unknown (not polled yet)", "monOnlyFails", `class="band"`,
		// Duplicate add opens the existing device; refresh cannot overlap
		// or let a stale reply win; zero times never render as year 1.
		"That address is already added", "pmAddrKey(x.addr,x.port)===pmAddrKey(addr,port)", "MON_LOADING", "MON_SEQ",
		"Never polled", "getFullYear()<2000", "Discovering ports…",
	} {
		if !strings.Contains(js, want) {
			t.Fatalf("app.js missing %s", want)
		}
	}
}

// The alerts select-all label belongs to the live page only; it must not
// leak over the monitored-ports page after a route change.
func TestSelectAllDoesNotLeakAcrossPages(t *testing.T) {
	js := asset(t, "app.js")
	for _, want := range []string{"aBatchWrap", "location.hash||'#mon')!=='#mon'"} {
		if !strings.Contains(js, want) {
			t.Fatalf("app.js missing %s", want)
		}
	}
	css := asset(t, "app.css")
	if !strings.Contains(css, ".page:not(.on){display:none!important}") {
		t.Fatal("app.css must hard-hide non-current pages")
	}
}

// Paused monitored ports: the flag round-trips through the API the page
// saves with, and the page offers per-row and batch pause/resume with a
// Paused status instead of stale rates.
func TestMonitoredPortPauseSurface(t *testing.T) {
	html := asset(t, "index.html")
	for _, want := range []string{`id="monBatchPause"`, `id="monBatchResume"`, "Batch pause", "Batch resume", `value="paused"`} {
		if !strings.Contains(html, want) {
			t.Fatalf("index.html missing %s", want)
		}
	}
	js := asset(t, "app.js")
	for _, want := range []string{
		"monTogglePause", "monBatchPause", "monBatchResume", "monBatchSetPaused",
		"x.paused?'Resume':'Pause'", "st==='paused'?'<span class=\"pst\">'+LB.tr('Paused')",
		"rateCell(x.live,'in',true,x.devEnabled,x.lastError,x.paused)",
		"'monBatchPause','monBatchResume'",
	} {
		if !strings.Contains(js, want) {
			t.Fatalf("app.js missing %s", want)
		}
	}
}
