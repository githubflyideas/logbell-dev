#!/usr/bin/env bash
# LogBell release gate: if any item fails, do not release.
# Usage: scripts/gate.sh        (needs the Go 1.27.5 toolchain; staticcheck, errcheck and govulncheck are downloaded automatically at pinned versions)
set -uo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/go/bin:$PATH"
fail=0
step() { printf '\n== %s\n' "$1"; }
bad() { echo "✗ $1"; fail=1; }
ok() { echo "✓ $1"; }

step "0. Toolchain version consistency (go.mod, CI and the release pipeline must pin the same version, so no line silently falls back to a vulnerable patch release)"
want=$(awk '$1=="toolchain"{sub("^go","",$2);print $2}' go.mod)
pins=$(grep -ho 'go-version: *"[^"]*"' .github/workflows/*.yml | sed 's/.*"\(.*\)"/\1/' | sort -u)
have=$(go env GOVERSION | sed 's/^go//')
if [ -z "$want" ]; then bad "go.mod has no toolchain line"
elif [ "$pins" != "$want" ]; then bad "go.mod says $want, workflows say: $(echo $pins)"
elif [ "$have" != "$want" ]; then bad "current Go is $have, go.mod requires $want (set GOTOOLCHAIN=go$want or upgrade Go)"
else ok "go.mod, gate.yml, release.yml and current Go are all $want"; fi

step "0b. GitHub Actions pinned to a full commit SHA (a moved tag cannot change what CI runs)"
unpinned=$(grep -nE '^[[:space:]]*(-[[:space:]]*)?uses:' .github/workflows/*.yml | grep -vE 'uses:[[:space:]]*[^@[:space:]]+@[0-9a-f]{40}([[:space:]]|$)' || true)
[ -z "$unpinned" ] && ok "every action pinned by SHA" || bad "pin every action to a 40-character commit SHA, with the tag in a comment: $unpinned"

step "1. gofmt"
out=$(gofmt -l .)
[ -z "$out" ] && ok "formatting clean" || bad "not formatted: $out"

step "2. go vet"
go vet ./... && ok "vet clean" || bad "vet problems"

step "3. staticcheck"
go run honnef.co/go/tools/cmd/staticcheck@2026.2.2 ./... && ok "staticcheck clean" || bad "staticcheck problems"

step "3b. errcheck (no swallowed errors; a blank _ = needs a same-line // reason), for every target OS"
ERRCHECK_VERSION=v1.30.0
ecbin=$(mktemp -d "${TMPDIR:-/tmp}/logbell-errcheck.XXXXXX")
if GOBIN="$ecbin" go install "github.com/kisielk/errcheck@$ERRCHECK_VERSION"; then
  for goos in linux windows darwin; do
    found=$(GOOS=$goos "$ecbin/errcheck" -blank -ignoretests -exclude scripts/errcheck-excludes.txt ./... 2>&1); rc=$?
    if [ $rc -gt 1 ]; then bad "errcheck could not run for $goos: $found"; continue; fi
    unexplained=$(printf '%s\n' "$found" | grep -v ' // ' | grep . || true)
    [ -z "$unexplained" ] && ok "errcheck clean ($goos)" || bad "unchecked errors ($goos):
$unexplained"
  done
else bad "could not install errcheck $ERRCHECK_VERSION"; fi
rm -rf "$ecbin"

step "4. govulncheck (reachable vulnerabilities must be 0)"
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./... && ok "no reachable vulnerabilities" || bad "reachable vulnerabilities found"

step "5. Zero panic, zero TODO/FIXME (excluding test code)"
src=$(find . -name '*.go' ! -name '*_test.go' ! -path './vendor/*')
p=$(grep -nE '\bpanic\(' $src || true)
[ -z "$p" ] && ok "no panic calls" || bad "panic found: $p"
t=$(grep -nE 'TODO|FIXME|XXX|HACK' $src || true)
[ -z "$t" ] && ok "no TODO/FIXME" || bad "to-do markers found: $t"
# regexp.MustCompile is allowed only for package-level literal patterns (compiled at init, covered as soon as tests run); user input inside functions must use regexp.Compile
m=$(grep -nE '^\s+.*regexp\.MustCompile\([^"`]' $src || true)
[ -z "$m" ] && ok "MustCompile only on literals" || bad "MustCompile on non-literal: $m"

step "6. Tests + race detector (includes the English-only guard)"
go test -race -count=1 ./... && ok "tests and race all pass" || bad "tests or race failed"

step "7. Minimal dependencies"
deps=$(go list -m all | tail -n +2 | wc -l)
direct=$(go list -m -f '{{if not .Indirect}}{{.Path}}{{end}}' all | tail -n +2)
echo "direct dependencies:" $direct
echo "total modules (incl. indirect): $deps"
[ "$(echo "$direct" | grep -c .)" -le 3 ] && ok "direct dependencies <= 3" || bad "more than 3 direct dependencies; needs review"

step "8. Coverage (real numbers, no package excluded)"
MIN_COVER=90
PKG_COVER=80
cover=$(mktemp "${TMPDIR:-/tmp}/logbell-cover.XXXXXX")
trap 'rm -f "$cover"' EXIT
cover_out=$(go test -count=1 -coverprofile="$cover" -cover ./... 2>&1)
echo "$cover_out" | sed 's/^/  /'
total=$(go tool cover -func="$cover" | awk '/^total:/{gsub("%","",$3);print $3}')
awk -v t="$total" -v m="$MIN_COVER" 'BEGIN{exit !(t+0>=m)}' && ok "total coverage ${total}% >= ${MIN_COVER}%" || bad "total coverage ${total}% below ${MIN_COVER}%"
low=$(echo "$cover_out" | awk '/coverage:/ {for (i=1;i<=NF;i++) if ($i=="coverage:") {v=$(i+1); sub("%","",v); if (v+0 < '"$PKG_COVER"') print $2, v"%"}}')
[ -z "$low" ] && ok "every package >= ${PKG_COVER}%" || bad "packages below ${PKG_COVER}%: $low"

step "9. Frontend (strict CSP: no inline scripts, inline handlers or <style> blocks; script syntax valid)"
S=internal/web/static
if grep -nE '<script>|<style|\son(click|change|input|submit|load|error|keydown|keyup|mouse[a-z]*)=' $S/*.html $S/*.js; then
  bad "inline script / style block / event handler found (CSP would block it)"
else ok "no inline scripts or event handlers"; fi
if command -v node >/dev/null; then
  err=0; for f in $S/*.js; do node --check "$f" || err=1; done
  [ $err -eq 0 ] && ok "frontend script syntax valid" || bad "frontend script syntax error"
else echo "  (node not installed; skipping frontend syntax check)"; fi

step "10. Test / code line ratio (stops tests quietly thinning out)"
MIN_RATIO=1.40
code=$(find . -name '*.go' ! -name '*_test.go' ! -path './vendor/*' -print0 | xargs -0 cat | wc -l)
test=$(find . -name '*_test.go' ! -path './vendor/*' -print0 | xargs -0 cat | wc -l)
ratio=$(awk -v t="$test" -v c="$code" 'BEGIN{printf "%.2f", t/c}')
awk -v r="$ratio" -v m="$MIN_RATIO" 'BEGIN{exit !(r+0>=m)}' && ok "test:code = ${test}:${code} = ${ratio} >= ${MIN_RATIO}" || bad "test:code = ${ratio} below ${MIN_RATIO} (new code must bring tests)"

echo
if [ $fail -eq 0 ]; then echo "gate passed"; else echo "gate failed; do not release"; fi
exit $fail
