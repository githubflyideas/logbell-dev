# Working on Logbell

## Upgrade compatibility (hard rule)

From v3.0.0 on, a new version must open the previous release's data directory directly: **swap only the binary, and after startup all data is still there** — logs, alerts, rules, accounts and passwords, notification channels, source settings, alert handling, audit, and the raw archive (`hosts/`, every line must still be there after the upgrade; it may be compressed but not lost).

- `TestUpgradeFromReleases` opens, with the current code, the data directory left by each release under `cmd/logbell/testdata/upgrade/` and checks it item by item. If it fails, compatibility is broken: fix the code, not the fixture.
- Fixtures are frozen. If a fixture or a comparison rule really must change, do it in a separate commit with separate review.
- The database schema may only migrate forward: adding tables, adding columns, and backfilling data are fine; do not delete or rename existing columns and tables, and do not change migrations that have already shipped. The same applies to config file fields (`settings.json`, `users.json`): fields may be added, but not renamed or given a new meaning, and new fields that are missing when read must have defaults.
- After a release and before the next version ships, add that version's fixture following `cmd/logbell/testdata/upgrade/README.md`; the gate (`TestThePreviousReleaseHasAFixture`) checks that the previous version's fixture is in place.
- If a new version adds new data that must be saved, add steps to create that kind of data in `scripts/upgrade-fixture/fixture.js`.

## Language (hard rule)

Code, comments, commit messages, pull request titles and bodies, and `CHANGELOG.md` are **English only**. Localized interface strings and sample or fixture data are product data, not violations, and stay as they are. `TestEnglishOnlyCommentsAndDocs` in `cmd/logbell/english_only_test.go` enforces this in the gate and CI; its allowlists cover only verbatim startup-log quotes in the quickstart and the sample syslog line in the upgrade-fixture script. Do not widen an allowlist to make a failure go away — translate the text instead.
