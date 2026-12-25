package web

import (
	"encoding/json"
	"html"
	"io/fs"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/auth"
	"github.com/githubflyideas/logbell/internal/rules"
	"github.com/githubflyideas/logbell/internal/settings"
	"github.com/githubflyideas/logbell/internal/syslog"
)

// English is the source language; every other language is one dictionary, static/lang/<code>.js, keyed by
// the English sentence.
const referencePack = "zh" // the key set every dictionary must match

// languages reads the language codes offered by the switch in i18n.js, without English.
func languages(t *testing.T) []string {
	t.Helper()
	js := asset(t, "i18n.js")
	i := strings.Index(js, "const LANGS={")
	if i < 0 {
		t.Fatal("LANGS not found in i18n.js")
	}
	body := js[i+len("const LANGS={"):]
	body = body[:strings.Index(body, "};")]
	var out []string
	for _, m := range regexp.MustCompile(`([a-z]{2}):"`).FindAllStringSubmatch(body, -1) {
		if m[1] != "en" {
			out = append(out, m[1])
		}
	}
	sort.Strings(out)
	return out
}

func packs(t *testing.T) map[string]map[string]string {
	t.Helper()
	out := map[string]map[string]string{}
	for _, code := range languages(t) {
		s := asset(t, "lang/"+code+".js")
		head := `LB_PACK("` + code + `",`
		end := strings.LastIndex(s, ");")
		if !strings.HasPrefix(s, head) || end < 0 {
			t.Fatalf("lang/%s.js must be a single %s{...}); call", code, head)
		}
		body := s[len(head):end]
		d := map[string]string{}
		if err := json.Unmarshal([]byte(body), &d); err != nil {
			t.Fatalf("lang/%s.js: %v", code, err)
		}
		if lines := strings.Count(strings.TrimSpace(body), "\n") - 1; lines != len(d) {
			t.Errorf("lang/%s.js: %d lines but %d distinct keys, so a key is repeated", code, lines, len(d))
		}
		out[code] = d
	}
	return out
}

func TestSeventeenLanguagesHaveADictionary(t *testing.T) {
	want := []string{"ar", "bn", "de", "es", "fr", "hi", "id", "ja", "ko", "pt", "ru", "th", "tr", "ur", "vi", "zh"}
	if got := languages(t); !slices.Equal(got, want) {
		t.Fatalf("languages offered: %v, want %v", got, want)
	}
	files, err := fs.Glob(static, "static/lang/*.js")
	if err != nil || len(files) != len(want) {
		t.Fatalf("%d dictionaries for %d languages (%v)", len(files), len(want), err)
	}
}

func TestDictionariesAreComplete(t *testing.T) {
	all := packs(t)
	ref := all[referencePack]
	if len(ref) < 1200 {
		t.Fatalf("only %d reference entries", len(ref))
	}
	for code, d := range all {
		var missing, extra []string
		for k := range ref {
			if strings.TrimSpace(d[k]) == "" {
				missing = append(missing, k)
			}
		}
		for k := range d {
			if _, ok := ref[k]; !ok {
				extra = append(extra, k)
			}
		}
		if len(missing) > 0 || len(extra) > 0 {
			sort.Strings(missing)
			sort.Strings(extra)
			t.Errorf("lang/%s.js: missing %q, not in the reference %q", code, missing, extra)
		}
	}
}

// Every {n} marker of the English sentence must be in the translation, or a value silently disappears.
func TestPlaceholdersSurviveTranslation(t *testing.T) {
	re := regexp.MustCompile(`\{\d+\}`)
	marks := func(s string) []string { m := re.FindAllString(s, -1); sort.Strings(m); return m }
	for code, d := range packs(t) {
		for k, v := range d {
			if !slices.Equal(marks(k), marks(v)) {
				t.Errorf("lang/%s.js %q: placeholders differ in %q", code, k, v)
			}
		}
	}
}

func needKeys(t *testing.T, what string, keys []string) {
	t.Helper()
	for code, d := range packs(t) {
		var missing []string
		for _, k := range keys {
			if _, ok := d[k]; !ok {
				missing = append(missing, k)
			}
		}
		if len(missing) > 0 {
			t.Errorf("lang/%s.js has no translation for %s: %q", code, what, missing)
		}
	}
}

// Event and group names are shown directly in the event dropdown and the rule table.
func TestEveryCatalogNameIsTranslated(t *testing.T) {
	var keys []string
	for _, ev := range syslog.Catalog {
		keys = append(keys, ev.Name, ev.Group)
	}
	needKeys(t, "a catalogue name", keys)
}

// Sentences with variables are built with LB.f (LBF in app.js); words joined to values are looked up with LB.tr.
func TestEveryScriptSentenceIsTranslated(t *testing.T) {
	var keys []string
	for _, m := range regexp.MustCompile(`(?:LBF|LB\.tr)\('((?:[^'\\]|\\.)*)'`).FindAllStringSubmatch(asset(t, "app.js"), -1) {
		keys = append(keys, strings.ReplaceAll(m[1], `\'`, `'`))
	}
	if len(keys) < 40 {
		t.Fatalf("only %d templates found; the pattern must be out of date", len(keys))
	}
	needKeys(t, "a script sentence", keys)
}

// Product names, protocol names and example values that read the same in every language.
var sameEverywhere = map[string]bool{
	"Logbell": true, "Syslog": true, "public": true, "MD5": true, "SHA1": true, "SHA224": true, "SHA256": true,
	"SHA384": true, "SHA512": true, "DES": true, "AES128": true, "AES192": true, "AES256": true, "Enter": true, "Esc": true,
	"-----BEGIN CERTIFICATE-----": true, "-----BEGIN PRIVATE KEY-----": true, "logbell.example.com": true,
	"admin@example.com": true, "logbell@example.com": true, "smtp.example.com:587": true,
	"/var/log/remote/**/*.log": true, "https://oapi.dingtalk.com/robot/send?access_token=...": true,
}

func TestEveryPageSentenceIsTranslated(t *testing.T) {
	strip := regexp.MustCompile(`(?s)<!--.*?-->|<code[^>]*>.*?</code>|<pre[^>]*>.*?</pre>|<textarea[^>]*>.*?</textarea>|<select[^>]*translate="no"[^>]*>.*?</select>`)
	text := regexp.MustCompile(`>([^<>]+)<`)
	attr := regexp.MustCompile(`\s(?:placeholder|title|aria-label)="([^"]*)"`)
	word := regexp.MustCompile(`[A-Za-z]{2}`)
	var keys []string
	for _, page := range []string{"index.html", "login.html"} {
		h := asset(t, page)
		found := attr.FindAllStringSubmatch(h, -1) // attributes of textarea are translated too
		found = append(found, text.FindAllStringSubmatch(strip.ReplaceAllString(h, "<x></x>"), -1)...)
		for _, m := range found {
			s := strings.TrimSpace(html.UnescapeString(m[1]))
			if word.MatchString(s) && !sameEverywhere[s] && !strings.HasPrefix(s, "<187>") {
				keys = append(keys, s)
			}
		}
	}
	// attributes written inside script markup
	script := asset(t, "app.js")
	for _, m := range regexp.MustCompile(`(?:placeholder|title|aria-label)="([^"$'+<>]*[A-Za-z]{2}[^"$'+<>]*)"`).FindAllStringSubmatch(script, -1) {
		if s := strings.TrimSpace(html.UnescapeString(m[1])); !sameEverywhere[s] {
			keys = append(keys, s)
		}
	}
	if len(keys) < 300 {
		t.Fatalf("only %d page sentences found", len(keys))
	}
	needKeys(t, "a page sentence", keys)
}

// The role name is sent by the server and shown beside the signed-in user.
func TestEveryRoleNameIsTranslated(t *testing.T) {
	var keys []string
	for _, name := range auth.Roles {
		keys = append(keys, name)
	}
	needKeys(t, "a role name", keys)
}

// Names joined with " / " are translated name by name, but only when every segment is a name: a sentence that
// merely lists values with slashes must stay whole.
func TestSlashJoinedNamesAreNotTranslatedPiecemeal(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	const probe = `const fs=require('fs'),vm=require('vm'),noop=()=>{};
const window={alert:noop,confirm:noop};
const ctx={window,localStorage:{getItem:()=>'zh',setItem:noop},matchMedia:()=>({matches:false,addEventListener:noop}),
 document:{write:noop,documentElement:{dataset:{}},readyState:'loading',addEventListener:noop,querySelectorAll:()=>[]},MutationObserver:class{observe(){}takeRecords(){}}};
vm.createContext(ctx);vm.runInContext(fs.readFileSync('static/i18n.js','utf8'),ctx);
window.LB_PACK('zh',{'Port down':'A','Active':'B','Firewall / NAT':'C'});
console.log(JSON.stringify(['Port down / Port down','Firewall / NAT / Port down','Idle / Active / Down'].map(window.LB.tr)));`
	out, err := exec.Command(node, "-e", probe).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if want := `["A / A","C / A","Idle / Active / Down"]`; strings.TrimSpace(string(out)) != want {
		t.Fatalf("got %s, want %s", out, want)
	}
}

// Device and keyword lists typed with a Chinese or Japanese input method use the full-width comma.
func TestListInputsAcceptTheFullWidthComma(t *testing.T) {
	js := asset(t, "app.js")
	if n := strings.Count(js, `split(/[,\uff0c\s]+/)`); n != 1 {
		t.Errorf("%d list inputs accept the full-width comma, want 1", n)
	}
	if strings.Contains(js, `split(/[,\s]+/)`) {
		t.Error("a list input splits on the ASCII comma only")
	}
}

// Group field names are free text typed by an operator and end up in the rules table.
func TestGroupFieldNamesAreEscaped(t *testing.T) {
	js := asset(t, "app.js")
	if !strings.Contains(js, `x.group_fields.map(f=>esc(LB.tr(FIELDS[f]||f)))`) {
		t.Error("group field names must be escaped before they are placed in markup")
	}
}

// Template names, groups, descriptions and tuning notes are shown in the
// rules page; the console translates them from the English source text.
func TestEveryTemplateTextIsTranslated(t *testing.T) {
	var keys []string
	for _, tp := range settings.Templates() {
		keys = append(keys, tp.Group, tp.Desc, tp.Tuning, tp.Rule.Name)
	}
	needKeys(t, "a template text", keys)
}

// The English console must not contain hardcoded Chinese: source text is
// English and other languages come from the dictionaries. The language
// names in the switch are the one exception.
func TestNoHardcodedChineseInConsole(t *testing.T) {
	han := regexp.MustCompile(`[\x{4e00}-\x{9fff}]`)
	for _, page := range []string{"index.html", "login.html", "app.js", "login.js"} {
		if m := han.FindString(asset(t, page)); m != "" {
			t.Errorf("%s contains hardcoded Chinese %q", page, m)
		}
	}
	js := asset(t, "i18n.js")
	js = regexp.MustCompile(`const LANGS=\{[^}]*\}`).ReplaceAllString(js, "")
	if m := han.FindString(js); m != "" {
		t.Errorf("i18n.js contains hardcoded Chinese %q outside the language names", m)
	}
}

// The description of a rule is put together from phrases by the server and translated by the console.
func TestEveryRuleDescriptionIsTranslated(t *testing.T) {
	src, err := os.ReadFile("../rules/summary.go")
	if err != nil {
		t.Fatal(err)
	}
	word := regexp.MustCompile(`[A-Za-z]{2}`)
	var keys []string
	for _, m := range regexp.MustCompile(`"((?:[^"\\\n]|\\.)*\{1\}(?:[^"\\\n]|\\.)*)"|say\("((?:[^"\\\n]|\\.)*)"`).FindAllStringSubmatch(string(src), -1) {
		if k := m[1] + m[2]; word.MatchString(k) {
			keys = append(keys, k)
		}
	}
	if len(keys) < 30 {
		t.Fatalf("only %d phrases found; the pattern must be out of date", len(keys))
	}
	for _, op := range rules.Ops {
		keys = append(keys, op)
	}
	needKeys(t, "a rule description", append(keys, "Critical", "Warning", "Info"))
}

// The same phrases in English must read like the summary of the API, and in another language hold no English.
func TestRuleDescriptionInTheConsole(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	max := 3
	r := rules.Rule{Events: []string{"port_down", "bgp_down"}, Exclude: "test", MaxSeverity: &max, GroupFields: []string{"interface"},
		Conds: []rules.Cond{{Field: "neighbor", Op: "eq", Value: "10.0.0.1"}, {Field: "my_field", Op: "exists"}},
		Count: 3, Window: rules.Duration(10 * time.Minute), Cooldown: rules.Duration(90 * time.Minute), Severity: "critical", NotifyUp: true}
	parts, err := json.Marshal(rules.Explain(r))
	if err != nil {
		t.Fatal(err)
	}
	js := asset(t, "app.js")
	line := func(start string) string {
		_, rest, ok := strings.Cut(js, "\n"+start)
		if !ok {
			t.Fatalf("app.js has no %q", start)
		}
		end := "\n"
		if strings.HasPrefix(start, "const FIELDS") {
			end = "};"
		}
		body, _, _ := strings.Cut(rest, end)
		return start + body + strings.TrimSpace(end)
	}
	say := func(lang string) string {
		probe := `const fs=require('fs'),vm=require('vm'),noop=()=>{};
const window={alert:noop,confirm:noop};
const ctx={window,localStorage:{getItem:()=>'` + lang + `',setItem:noop},
 document:{write:noop,documentElement:{dataset:{}},readyState:'loading',addEventListener:noop,querySelectorAll:()=>[]},MutationObserver:class{observe(){}takeRecords(){}}};
vm.createContext(ctx);vm.runInContext(fs.readFileSync('static/i18n.js','utf8'),ctx);ctx.LB=window.LB;ctx.LB_PACK=window.LB_PACK;ctx.LBF=(k,...a)=>window.LB.f(k,...a);
if('` + lang + `'!=='en')vm.runInContext(fs.readFileSync('static/lang/` + lang + `.js','utf8'),ctx);
vm.runInContext(process.argv[1]+';out=JSON.parse(process_parts).map(inWords).join("; ")',Object.assign(ctx,{process_parts:process.argv[2]}));
console.log(ctx.out);`
		out, err := exec.Command(node, "-e", probe, line("const FIELDS=")+"\n"+line("function inWords("), string(parts)).CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if got, want := say("en"), rules.Summary(r); strings.ReplaceAll(got, "Neighbor", "neighbor") != want {
		t.Errorf("English:\ngot  %s\nwant %s", got, want)
	}
	zh := say("zh")
	for _, keep := range []string{"10.0.0.1", "my_field", "test"} { // typed by the operator
		if !strings.Contains(zh, keep) {
			t.Errorf("%q is gone from %s", keep, zh)
		}
		zh = strings.ReplaceAll(zh, keep, "")
	}
	if m := regexp.MustCompile(`[A-Za-z]{2,}`).FindAllString(strings.NewReplacer("down", "", "BGP", "").Replace(zh), -1); len(m) > 0 {
		t.Errorf("English left in the Chinese description: %q in %s", m, zh)
	}
}
