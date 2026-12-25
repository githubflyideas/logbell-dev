package web

import (
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The front end is plain JavaScript with no build step and no browser in CI, so these tests read the shipped files
// and check the contracts a typo would break: every button has a handler, every id the script looks up exists,
// nothing inline that the CSP would refuse, and every script and style they name is served.

func asset(t *testing.T, name string) string {
	t.Helper()
	b, err := fs.ReadFile(static, "static/"+name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestEveryDataActionHasAHandler(t *testing.T) {
	html, js := asset(t, "index.html"), asset(t, "app.js")
	used := map[string]bool{}
	for _, m := range regexp.MustCompile(`data-(?:click|change|input)="([^"]+)"`).FindAllStringSubmatch(html+js, -1) {
		if !strings.HasPrefix(m[1], "$") { // built from a variable: the names passed to it are collected below
			used[m[1]] = true
		}
	}
	for _, m := range regexp.MustCompile(`'((?:wiz|ev)[A-Z][A-Za-z]+)'`).FindAllStringSubmatch(js, -1) {
		used[m[1]] = true
	}
	if len(used) < 20 {
		t.Fatalf("only %d actions found; the pattern must be out of date", len(used))
	}
	known := map[string]bool{}
	i, j := strings.Index(js, "const ACT="), strings.Index(js, "function dispatch")
	if i < 0 || j < i {
		t.Fatal("ACT table not found")
	}
	for _, m := range regexp.MustCompile(`(?m)^ ([A-Za-z0-9_]+):`).FindAllStringSubmatch(js[i:j], -1) {
		known[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`(?:async )?function ([A-Za-z0-9_]+)`).FindAllStringSubmatch(js, -1) {
		known[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`window\.([A-Za-z0-9_]+)\s*=`).FindAllStringSubmatch(js, -1) {
		known[m[1]] = true
	}
	var missing []string
	for n := range used {
		if !known[n] {
			missing = append(missing, n)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("data-click/change/input names with no handler: %v", missing)
	}
}

func TestEveryLookedUpIDExists(t *testing.T) {
	html, js := asset(t, "index.html"), asset(t, "app.js")
	have := map[string]bool{}
	for _, m := range regexp.MustCompile(`id="([^"$]+)"`).FindAllStringSubmatch(html+js, -1) {
		have[m[1]] = true
	}
	var missing []string
	for _, m := range regexp.MustCompile(`\$\('([A-Za-z0-9_]+)'\)`).FindAllStringSubmatch(js, -1) {
		if !have[m[1]] {
			missing = append(missing, m[1])
		}
	}
	if len(missing) > 0 {
		t.Fatalf("app.js looks up ids that no page defines: %v", missing)
	}
	if len(have) < 100 {
		t.Fatalf("only %d ids", len(have))
	}
}

func TestDuplicateIDsInThePage(t *testing.T) {
	html := asset(t, "index.html")
	seen := map[string]int{}
	for _, m := range regexp.MustCompile(`\sid="([^"]+)"`).FindAllStringSubmatch(html, -1) {
		seen[m[1]]++
	}
	for id, n := range seen {
		if n > 1 {
			t.Errorf("id %q appears %d times: getElementById would pick one at random", id, n)
		}
	}
}

func TestNoInlineScriptOrHandlers(t *testing.T) {
	// The Content-Security-Policy forbids all of these, so each would silently do nothing in a browser.
	for _, name := range []string{"index.html", "login.html"} {
		h := asset(t, name)
		if m := regexp.MustCompile(`(?i)\son[a-z]+\s*=`).FindString(h); m != "" {
			t.Errorf("%s: inline event handler %q", name, m)
		}
		for _, tag := range regexp.MustCompile(`(?i)<script[^>]*>`).FindAllString(h, -1) {
			if !strings.Contains(strings.ToLower(tag), " src=") {
				t.Errorf("%s: inline <script>: %s", name, tag)
			}
		}
		if strings.Contains(strings.ToLower(h), "javascript:") {
			t.Errorf("%s: javascript: URL", name)
		}
		if regexp.MustCompile(`(?i)<style[\s>]`).MatchString(h) {
			t.Errorf("%s: inline <style> (style-src is 'self')", name)
		}
	}
	js := asset(t, "app.js")
	for _, bad := range []string{"eval(", "new Function(", `onclick="`, `onchange="`, `onerror="`, "document.write("} {
		if strings.Contains(js, bad) {
			t.Errorf("app.js contains %q", bad)
		}
	}
}

func TestEveryScriptAndStyleReferenceIsServed(t *testing.T) {
	for _, page := range []string{"index.html", "login.html"} {
		h := asset(t, page)
		for _, m := range regexp.MustCompile(`(?:src|href)="(/?[A-Za-z0-9_.\-]+\.(?:js|css))"`).FindAllStringSubmatch(h, -1) {
			name := strings.TrimPrefix(m[1], "/")
			if name == "notify-types.js" {
				continue // generated from the channel registry, not embedded
			}
			if _, err := fs.Stat(static, "static/"+name); err != nil {
				t.Errorf("%s references %s which is not embedded", page, name)
			}
		}
	}
}

func TestStaticFilesAreServedWithTheRightTypes(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.login("admin", adminPass)
	for path, ctype := range map[string]string{"/": "text/html", "/index.html": "text/html", "/app.js": "javascript", "/app.css": "text/css", "/i18n.js": "javascript",
		"/lang/zh.js": "javascript", "/lang/ar.js": "javascript",
		"/login.html": "text/html", "/login.js": "javascript", "/login.css": "text/css"} {
		req, _ := http.NewRequest("GET", e.srv.URL+path, nil)
		resp, err := c.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusMovedPermanently && path == "/index.html" {
			continue // net/http redirects /index.html to /
		}
		if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Type"), ctype) {
			t.Errorf("%s: %d %q", path, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		if resp.Header.Get("Content-Security-Policy") == "" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: security headers missing", path)
		}
	}
	if code, m := c.do("GET", "/no-such-file.js", ""); code != 404 || errCode(m) != ErrNotFound {
		t.Errorf("unknown path: %d %v", code, m)
	}
}

func TestJavaScriptParses(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; syntax is checked in CI where it is")
	}
	files := []string{"app.js", "i18n.js", "login.js"}
	for _, code := range languages(t) {
		files = append(files, "lang/"+code+".js")
	}
	for _, f := range files {
		path := t.TempDir() + "/" + strings.ReplaceAll(f, "/", "-")
		if err := writeAsset(t, f, path); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(node, "--check", path).CombinedOutput(); err != nil {
			t.Errorf("%s does not parse: %v\n%s", f, err, out)
		}
	}
}

func writeAsset(t *testing.T, name, to string) error {
	t.Helper()
	return osWriteFile(to, []byte(asset(t, name)))
}

func osWriteFile(p string, b []byte) error { return os.WriteFile(p, b, 0o600) }

// The onboarding hint ("no logs received yet") appears only when the store has never held a log: after a restart the last 60 minutes may be 0,
// while the log table is full; showing both would make people think data was lost.
func TestOnboardingCardOnlyWhenNoLogsEver(t *testing.T) {
	js := asset(t, "app.js")
	if !strings.Contains(js, "!s.any") {
		t.Fatal("app.js must check stats.store.any before showing the onboarding hint")
	}
}

// On phones, tables scroll horizontally and cells do not wrap; otherwise a column gets squeezed to one character per line.
func TestTablesScrollSidewaysOnPhones(t *testing.T) {
	css := asset(t, "app.css")
	i := strings.Index(css, "@media(max-width:640px){table{")
	if i < 0 {
		t.Fatal("app.css is missing the phone table styles")
	}
	block := css[i:]
	block = block[:strings.Index(block, "}}")]
	for _, want := range []string{"overflow-x:auto", "white-space:nowrap", "td.raw{white-space:normal"} {
		if !strings.Contains(block, want) {
			t.Errorf("phone table styles are missing %s", want)
		}
	}
}

// The console no longer uses the browser built-in confirm / prompt / alert: confirmD / askD / toast everywhere,
// and the login page no longer uses inline styles (the content-security-policy would block them).
func TestNoNativeDialogs(t *testing.T) {
	js := string(asset(t, "app.js"))
	for _, bad := range []string{"alert(", "confirm(", "prompt("} {
		for i := strings.Index(js, bad); i >= 0; {
			// confirmD( / askD( are ours; a bare confirm( not preceded by a letter is a native call
			if i == 0 || !isIdent(js[i-1]) {
				t.Errorf("app.js still uses the browser built-in %s...: ...%s...", bad, js[max(0, i-30):min(len(js), i+40)])
			}
			next := strings.Index(js[i+1:], bad)
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	if strings.Contains(string(asset(t, "login.html")), "style=") {
		t.Error("login.html must not have inline styles")
	}
	for _, want := range []string{"function confirmD", "function askD", `role','alertdialog'`} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js is missing %s", want)
		}
	}
}

func isIdent(b byte) bool {
	return b == '_' || b == '$' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// On phones, tables with a header become cards: the script labels each cell with its column name and the styles lay it out as "column: value".
func TestPhoneTablesBecomeCards(t *testing.T) {
	js, css := asset(t, "app.js"), asset(t, "app.css")
	for _, want := range []string{"function cardify", "dataset.l=names[j]", "classList.add('cards')"} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js is missing %s", want)
		}
	}
	for _, want := range []string{"table.cards>tbody:first-child>tr:first-child{display:none}", "content:attr(data-l)", "table.cards td:empty{display:none}"} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css is missing %s", want)
		}
	}
}

// A few accessibility baselines (the full check is scripts/a11y/run.js; axe-core needs a real browser):
// every page has an h1, the login page has a main region, the jump button accessible name contains its visible text, and contrast tokens do not regress to pale grey.
func TestAccessibilityBaseline(t *testing.T) {
	idx, login, css := asset(t, "index.html"), asset(t, "login.html"), asset(t, "app.css")
	if !strings.Contains(idx, `<h1 class="bh">`) {
		t.Error("index.html is missing an h1")
	}
	if !strings.Contains(login, "<main>") {
		t.Error("login.html is missing a main region")
	}
	if strings.Contains(idx, "Search or jump") {
		t.Error("the top search button was removed at the owner's ruling and must stay gone")
	}
	for _, bad := range []string{"--faint:#8a93a1", "--warn:#a85a00", "row-off td:not(:first-child):not(:last-child){opacity"} {
		if strings.Contains(css, bad) {
			t.Errorf("app.css regressed to a low-contrast form: %s", bad)
		}
	}
	if !strings.Contains(asset(t, "app.js"), "function a11yFix") {
		t.Error("app.js is missing a11yFix")
	}
}

// v2.0.0: the correlation/recognition settings page is removed, fault merging is on by default with no knobs, and login attacks are a built-in rule template.
func TestSmartSettingsPageIsGone(t *testing.T) {
	idx := asset(t, "index.html")
	for _, gone := range []string{"dcasset", "Correlation", `id="p-smart"`, `id="p-devices"`, `id="p-traffic"`, "Daily report"} {
		if strings.Contains(idx, gone) {
			t.Errorf("index.html still contains removed content %q", gone)
		}
	}
}

// Regression: alert cards called ago()/alertHost() which were never defined, so the
// first alert froze the home page (hero stuck, KPIs skeleton, no cards).
func TestAlertCardHelpersAreDefined(t *testing.T) {
	js := asset(t, "app.js")
	for _, def := range []string{"const ago=", "const alertHost="} {
		if !strings.Contains(js, def) {
			t.Fatalf("app.js uses but does not define %s", def)
		}
	}
}

// TestSystemSubPagesSitBesideOverview: Receive, Archive and Backup are sub-pages
// at the same level as Overview/Accounts/Audit: each is a plain #hash link in the system
// sub-nav, route() knows the hash (an unknown one falls back to the monitor
// page), and the system page has cards for that hash and no in-page section bar.
func TestSystemSubPagesSitBesideOverview(t *testing.T) {
	html, js := asset(t, "index.html"), asset(t, "app.js")
	sub := html[strings.Index(html, `<nav id="sub"`):]
	sub = sub[:strings.Index(sub, "</nav>")]
	sys := sub[strings.Index(sub, `data-g="sys"`):]
	page := html[strings.Index(html, `id="p-system"`):]
	page = page[:strings.Index(page, "</main>")]
	for _, h := range []string{"system", "receive", "archive", "backup"} {
		if !strings.Contains(sys, `<a href="#`+h+`">`) {
			t.Errorf("#%s is not a link in the system sub-nav", h)
		}
		if !strings.Contains(js, `'`+h+`'`) || !strings.Contains(js, "const SYSSEC=[") {
			t.Errorf("route() does not know #%s", h)
		}
		if !strings.Contains(page, `data-sec="`+h+`"`) {
			t.Errorf("no card on the system page belongs to #%s", h)
		}
	}
	if strings.Count(page, `class="card`) != strings.Count(page, `data-sec="`) {
		t.Error("every system card must name the sub-page it belongs to, or it shows on none")
	}
	if strings.Contains(html, "secnav") || strings.Contains(html, "data-sys-sec") {
		t.Error("the in-page section bar is back")
	}
}

// TestAddChannelDialogOpensBeforeTypeCatalogueLoads: clicking "add channel"
// must open the dialog at once. It used to await the type catalogue first, so
// a slow or hanging /api/v1/notify/types made the button look dead.
func TestAddChannelDialogOpensBeforeTypeCatalogueLoads(t *testing.T) {
	js := asset(t, "app.js")
	i := strings.Index(js, "function editTarget(")
	if i < 0 {
		t.Fatal("editTarget not found")
	}
	body := js[i:]
	if j := strings.Index(body, "\nconst formT="); j >= 0 {
		body = body[:j]
	}
	open := strings.Index(body, "dlgNt.showModal()")
	load := strings.Index(body, "loadNtypes()")
	if open < 0 || load < 0 || open > load {
		t.Error("editTarget must show the dialog before loading the type catalogue")
	}
	if strings.Contains(body, "await loadNtypes()") {
		t.Error("editTarget must not await the type catalogue before opening")
	}
}

// TestChannelCatalogueShipsWithPage: the add-channel dialog's type menu must
// not depend on a separate API request succeeding. The catalogue is served
// as /notify-types.js and loaded before app.js; the dialog also has a type
// search and the common channels as static fallback options.
func TestChannelCatalogueShipsWithPage(t *testing.T) {
	html, js := asset(t, "index.html"), asset(t, "app.js")
	if i, j := strings.Index(html, "/notify-types.js"), strings.Index(html, "/app.js"); i < 0 || j < 0 || i > j {
		t.Error("index.html must load /notify-types.js before /app.js")
	}
	for _, want := range []string{`id="n_search"`, `data-input="ntSearch"`, `value="feishu"`, `value="wecom"`, `value="webhook"`, `value="smtp"`} {
		if !strings.Contains(html, want) {
			t.Errorf("channel dialog is missing %s", want)
		}
	}
	for _, want := range []string{"window.NTYPES_CATALOG", "function ntRenderTypes(", "function ntSearch("} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js is missing %s", want)
		}
	}
}

// TestNavShape: there is no Setup top tab. Log rules, notification channels
// and port traffic live under Monitor; change-password lives inline in
// System overview, not in the header or the sub-nav.
func TestNavShape(t *testing.T) {
	html := asset(t, "index.html")
	top := html[strings.Index(html, `<nav id="top"`):]
	top = top[:strings.Index(top, "</nav>")]
	if strings.Contains(top, "Setup") || strings.Count(top, "<a ") != 2 {
		t.Errorf("top nav must be Monitor + System only: %s", top)
	}
	sub := html[strings.Index(html, `<nav id="sub"`):]
	sub = sub[:strings.Index(sub, "</nav>")]
	mon := sub[strings.Index(sub, `data-g="mon"`):strings.Index(sub, `data-g="sys"`)]
	for _, h := range []string{"mon", "history", "rules", "notify", "ports"} {
		if !strings.Contains(mon, `<a href="#`+h+`"`) {
			t.Errorf("#%s is not in the monitor sub-nav", h)
		}
	}
	sys := sub[strings.Index(sub, `data-g="sys"`):]
	if strings.Contains(sys, "Change password") {
		t.Error("change-password must not be in the system sub-nav")
	}
	if !strings.Contains(html, `id="pw2_old"`) || !strings.Contains(html, `id="ovVersion"`) {
		t.Error("overview must carry the inline password form and the version")
	}
	header := html[:strings.Index(html, "</header>")]
	if strings.Contains(header, "Change password") {
		t.Error("change-password must not be in the header")
	}
}
