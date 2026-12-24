# Compatibility

This file says what Logbell keeps stable from release to release, what it may change, and how a change that breaks something is announced. "Stable" means: a newer release keeps it working, and a test or a release check enforces it where one is named.

## Stable

| What | Promise | Enforced by |
|---|---|---|
| Data directory | From 3.0.0 on, a newer release opens an older release's data directory with only the binary swapped: accounts log in with their passwords, rules, channels, alerts, logs, archive and audit chain are all still there. | `TestUpgradeFromReleases` over the frozen fixtures in `cmd/logbell/testdata/upgrade/`; the release pipeline refuses a tag when the previous release has no fixture |
| `settings.json` | Fields may be added, never renamed or repurposed. A new field has a default that keeps the old behaviour. Fields of removed features are ignored and dropped on the next save, never reinterpreted. | Upgrade fixtures; `CLAUDE.md` rule for reviewers |
| Raw archive | `data/hosts/<source IP>/<date>.log[.gz]`, one line per entry (receive time, source IP, raw text), and `SHA256SUMS`. Never deleted automatically except below 5% free disk, with a critical alert. | `internal/archive` tests |
| Command line | Existing flags and their environment variables keep their meaning. The first line of `-version` stays `Logbell <version>`; later lines may be added. | `TestVersionFirstLineIsStable`, `cmd/logbell` tests |
| HTTP API | Everything under `/api/v1/` keeps its paths, methods and response fields; fields may be added. Error responses keep the shape `{"error": {"code": ..., "message": ...}}` and existing `code` values; the `message` text may change. `/healthz`, `/readyz` and `/api/v1/version` stay unauthenticated. | `internal/web` tests, role matrix test, OpenAPI test |
| Backups | A backup made by 3.0.0 or later restores on a newer release. | `TestRestoreV1BackupWithRemovedFeatures` and the other backup tests |
| Platforms | Release binaries for linux/amd64, linux/arm64, darwin/arm64 and windows/amd64, statically linked with no system libraries. | Release build; CI runs the tests on Linux and Windows |

## May change without notice

- The web console's HTML, CSS, JavaScript, layout and wording, including translations.
- Log message text on stderr (use `-log-format json` and the fields, not the text).
- Anything under `internal/`: Logbell is a program, not a library.
- Internal SQLite tables and the log shard layout under `data/logs/`, as long as the data directory promise above holds.
- Built-in rule templates and the event library: they grow, and a template that proves wrong can be corrected.

## Removing something

A stable item is removed only in a minor or major release, never in a patch, and:

1. The release notes in `CHANGELOG.md` name what is removed and what to use instead.
2. Removed API endpoints answer 404 for GET and 405 for write methods, so a script fails loudly instead of silently doing nothing.
3. Old data for the removed feature is ignored and left in place or cleaned up with a note in the startup log; it is never deleted without that note.

## Downgrades

Not supported. An older binary is not guaranteed to read a data directory that a newer one has written. Keep the backup from before the upgrade (System › Backup) if you may need to go back.
