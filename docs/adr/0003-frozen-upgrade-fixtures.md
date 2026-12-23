# 0003. Upgrade compatibility proven by frozen fixtures

Status: Accepted (v2.1)

## Context

The worst failure for an operator is an upgrade that loses rules, accounts or history. Unit tests of a migration only prove the cases someone thought of.

## Decision

After each release, commit the data directory that release itself produced, plus what its API showed (`cmd/logbell/testdata/upgrade/<version>/`). `TestUpgradeFromReleases` opens every fixture with the current code and requires every record and field to survive. Fixtures are frozen: when old data stops loading, the code changes, not the fixture. A change to a fixture or a comparison rule goes in its own commit with its own review. The release pipeline refuses a tag when the previous release has no fixture.

## Consequences

- Upgrades are tested against real data from every release since v1.2.0.
- New settings fields are added, never renamed; this is why the dcasset address returned as `dcasset_link` instead of reusing v1's `dcasset_url`.
- Making a fixture needs a manual step after each release (Node and Playwright, see the fixture README).
