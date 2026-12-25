# Upgrade compatibility fixtures

**Hard rule: a new version must open the previous release's data directory directly — swap only the binary, and all data is still there.**

Fixtures start at **v3.0.0**, the first release with English data; earlier releases are not upgraded from.

Each subdirectory is a fixture left by one release:

- `data/`: the data directory that version generated itself (logs, alerts, rules, accounts, notifications, source settings, acknowledged alerts, audit).
- `expect.json`: what that version showed through the API at the time, plus account passwords (for testing only).

`TestUpgradeFromReleases` (`cmd/logbell/upgrade_test.go`) opens every fixture with the current code and requires:

- it starts normally, without re-creating the administrator;
- every account can log in with its original password;
- every record and every field in `expect.json` is still there after the upgrade (a new version may add fields and records); only fields that inherently change over time are not compared (last login, count in the last 24 hours, silence state, etc., listed in the test);
- the audit hash chain is intact, with no fewer records than before the upgrade.

## Fixtures are frozen

Once committed, a fixture does not change. If a new version cannot read old data, the code is what must change, not the fixture. When a fixture or a comparison rule in the test really must change, do it in a separate commit with separate review; do not put it in the same commit as the code that makes it pass.

## Adding a fixture after a release

After releasing `vX.Y.Z` and before the next version ships, add `vX.Y.Z/`. `TestThePreviousReleaseHasAFixture` fails from the first entry under "Unreleased" in `CHANGELOG.md` until it is there, and so does the gate.

```bash
# 1. Start the just-released version in an empty directory (default ports 8080 / 514).
#    Use the official release binary (check it against SHA256SUMS), and -tls off: the test
#    runs the new version with -tls off, so the recorded Web HTTPS state must match.
mkdir /tmp/fx && cd /tmp/fx
cp <vX.Y.Z logbell> ./logbell && ./logbell -tls off     # note the printed temporary password

# 2. In another terminal, create data (needs Node and Playwright)
cd <repo>/scripts/upgrade-fixture
export LOGBELL_URL=http://localhost:8080
node fixture.js seed '<temporary password>'
./sendlogs.sh && sleep 25        # wait for the alert merging window to pass
node fixture.js ack
node fixture.js expect vX.Y.Z /tmp/fx/expect.json

# 3. Back in the first terminal, press Ctrl+C to exit cleanly (database log merged back into the main file), then put it in the repo
mkdir -p <repo>/cmd/logbell/testdata/upgrade/vX.Y.Z
cp -r /tmp/fx/data /tmp/fx/expect.json <repo>/cmd/logbell/testdata/upgrade/vX.Y.Z/
go test ./cmd/logbell -run TestUpgradeFromReleases
```

If a new version adds new data that must be saved (a new table, a new config item), add steps to create that kind of data in `seed` in `fixture.js`, so the next fixture covers it.
