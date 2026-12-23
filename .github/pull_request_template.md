<!--
Write the pull request title and body in English only.
The same rule covers code, comments, commit messages and CHANGELOG.md.
Localized UI strings (the console dictionaries) and sample or
fixture data are product data and stay as they are.
-->

## Summary

<!-- What this change does, and why, in one or two sentences. -->

## Changes

<!-- The concrete changes, one bullet each. Name the user-visible
behaviour first, then internals. -->

-

## Tests

<!-- What was run and what passed. The release gate is scripts/gate.sh;
say so explicitly if it was not run in full, and why. -->

- [ ] `bash scripts/gate.sh` passes (gofmt, vet, staticcheck,
      govulncheck, tests with race detector, coverage, frontend checks)
- [ ] New or changed behaviour has a test that fails without this change
- [ ] README and CHANGELOG.md updated if behaviour, version claims or
      numbers changed
