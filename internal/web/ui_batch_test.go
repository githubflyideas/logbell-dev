package web

import (
	"strings"
	"testing"
)

// The fyx UI batch: channel intro and delivery column gone, one page
// column width, two-line enlarged logo with no subtitle, no top
// search/live pill or shortcut hint bar, monitored-port batch actions,
// rule match test on the live page under maintenance, clear-filters,
// maintenance dropdowns, and the version on the overview.
func TestUIBatchSurface(t *testing.T) {
	html, js, css := asset(t, "index.html"), asset(t, "app.js"), asset(t, "app.css")
	for _, gone := range []string{
		"alerts are pushed to every enabled channel",
		"Delivery status", "Not sent yet", "Search or jump", `id="live"`, "hint kh",
		"Syslog keyword alerting and archiving", `<span class="tagline">`, "Save and back to list", "Save port",
	} {
		if strings.Contains(html, gone) || strings.Contains(js, gone) {
			t.Errorf("removed UI text is back: %q", gone)
		}
	}
	for _, want := range []string{
		`class="brand-logo"`, `<img src="/logo.svg"`, `<link rel="icon" type="image/svg+xml" href="/logo.svg">`, `<span class="brand-name">LogBell</span>`, `id="hdrVersion"`,
		`data-click="clearLogFilter"`, "Clear filters",
		`<select id="m_rule"`, `<select id="m_host"`, "All rules", "All devices",
		`id="hdrVersion"`,
		`id="monBatchEdit"`, `id="monBatchDel"`, "Batch edit", "Batch delete",
		`<a href="#monitored" class="adm">Monitored ports</a><a href="#ports" class="adm">SNMP probe</a>`,
		`id="pm_addr" placeholder="Device IP"`, `<label>Device IP`, `<label>Community`,
		`id="pm_comm" type="password" placeholder="public"`,
		`id="pm_port" type="number" min="1" max="65535" value="161"`,
		`data-click="pmAdvToggle" id="pm_adv_btn"`, `>Advanced</button>`,
		`class="toolbar" id="pm_v3" style="display:none"`, `id="pm_user"`, `id="pm_auth"`, `id="pm_priv"`,
		`Username <span class="req"`, `Priv (optional)`, `id="pm_auth_req"`, `id="pm_priv_req"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %s", want)
		}
	}
	// One row: IP, community, port 161, Advanced, then the add button.
	// No hostname field and no version selector; a filled v3 username
	// inside Advanced is what selects v3.
	order := []string{`id="pm_addr"`, `id="pm_comm"`, `id="pm_port"`, `id="pm_adv_btn"`, `data-click="addPortDev"`}
	for i := 1; i < len(order); i++ {
		if strings.Index(html, order[i-1]) > strings.Index(html, order[i]) {
			t.Errorf("SNMP add row order wrong: %s must come before %s", order[i-1], order[i])
		}
	}
	for _, gone := range []string{`id="pm_name"`, `id="pm_ver"`} {
		if strings.Contains(html, gone) {
			t.Errorf("removed SNMP field is back: %s", gone)
		}
	}
	if strings.Index(html, `id="pm_v3"`) < strings.Index(html, `data-click="addPortDev"`) {
		t.Error("SNMPv3 fields must sit in the Advanced row below the add bar")
	}
	if !strings.Contains(css, "input:focus::placeholder") {
		t.Error("placeholder must disappear on click/focus")
	}
	for _, want := range []string{"function pmV3Marks", "function pmDevProtoChange", "function pmAdvToggle", "snmp_version:user?'v3':'v2c'", `placeholder="public" title="Community (optional, blank = public)"`} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %s", want)
		}
	}
	// Rule match test sits on the live page, after maintenance, before logs;
	// it no longer lives on the rules page.
	mon := html[strings.Index(html, `id="p-mon"`):strings.Index(html, `id="p-rules"`)]
	mi, ti, li := strings.Index(mon, "Maintenance windows"), strings.Index(mon, "Rule match test"), strings.Index(mon, `id="logCard"`)
	if mi < 0 || ti < 0 || li < 0 || !(mi < ti && ti < li) {
		t.Error("rule match test must be on the live page under maintenance, above the log stream")
	}
	rules := html[strings.Index(html, `id="p-rules"`):strings.Index(html, `id="p-ports"`)]
	if strings.Contains(rules, "Rule match test") {
		t.Error("rule match test must not stay on the rules page")
	}
	for _, want := range []string{
		"function clearLogFilter", "function loadMuteOptions", "/api/v1/version",
		"MON_SEL", "monToggleSel", "monToggleAllSel", "monBatchEdit", "monBatchDel", "monBatchApply",
		"location.hash='#mon';$('tline')",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %s", want)
		}
	}
	for _, want := range []string{"scrollbar-gutter:stable", "padding:var(--s4) var(--page-inset)", ".brand-logo", "width:72px;height:72px"} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css missing %s", want)
		}
	}
}
