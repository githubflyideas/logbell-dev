# Quality measures (referencing ISO/IEC 25023)

> Each measure gives: measurement function, measurement method (a reproducible command), target value, and the value measured this time.
> Identifiers follow the 25023 naming style (characteristic abbreviation-number-G/S); before citing them externally, check each number and definition against the standard text.
> Historical measurement environment: 4 vCPU (Intel Xeon 2.30GHz), Linux, Go 1.27.4, sender and LogBell on the same machine (conservative).
> Re-measured 2026-12-08: 1.5-core throttled shared virtual machine, load 6–12 during measurement, sender and LogBell on the same machine. The performance rows below are all from this measurement; numbers under different conditions are not comparable.

## Functional suitability

| ID | Measure | Measurement function | Method | Target | Measured |
|---|---|---|---|---|---|
| FCp-1-G | Functional coverage | Implemented features / required features | Against the requirements list (end of this document) | First version ≥ 80% | 23 / 23 = 100% |
| FCr-1-G | Functional correctness rate | Samples passing assertions / total samples | `go test ./...` | 100% | 100% |

## Performance efficiency

| ID | Measure | Measurement function | Method | Target | Measured |
|---|---|---|---|---|---|
| PTb-1-G | Mean processing time | Full-path time per log line | `go test -bench Handler ./cmd/logbell` | ≤ 100 µs | About 145 µs (**target not met**, 2026-12-09 shared throttled machine, load 1–2.5) |
| PTb-1-G | Single-core parsing time | Parsing + events + default rules | `go test -bench Pipeline ./internal/rules` | ≤ 100 µs | About 68 µs (2026-12-09, same conditions) |
| PRu-2-G | Memory usage | Peak resident memory under sustained load (VmHWM) | Feeding 100,000 lines over TCP | ≤ 256 MB | About 341 MB (**target not met**, while draining the backlog, 2026-12-09) |
| PCa-1-G | Processing capacity | Sustained storage rate (by disk writing) | `BenchmarkWriteToDisk` + TCP feed | ≥ 10000 lines/second | Disk writing about 6500 lines/second; TCP feed sustained about 8000 lines/second, 100,000 lines with zero drops (**target not met**, shared throttled machine, 2026-12-09) |
| PCa-2-G | Overload visibility | Whether dropped lines are counted | After the TCP feed, check `/api/v1/stats` and `/healthz` | Must be counted | 2026-12-09 feed had zero drops; in earlier overload measurements all drops were counted, and written+dropped reconciled |
| PTb-2-G | Historical search | Time for each kind of search over 500,000 rows | Measured on a seeded database | ≤ 20 seconds (API timeout) | Full-text 23–125 ms, event with zero hits about 6 ms, unfiltered about 6 ms; event hits were originally 6.4 seconds (IN materialisation), after switching to JOIN, on a 96,000-row database, 1.55 seconds → within 14 ms; device filter 5.25 seconds cold cache, millisecond level warm cache |

## Reliability

| ID | Measure | Measurement function | Method | Target | Measured |
|---|---|---|---|---|---|
| RMa-1-G | Defect density (gate) | Number of gate failures | `scripts/gate.sh` | 0 | 0 |
| RFt-1-G | Abnormal-input tolerance | Crashes during fuzzing / executions | `go test -fuzz FuzzParse` (60 seconds), `FuzzFrame` (30 seconds) | 0 | 0 / 94669; 0 / 2352610 |
| RFt-2-G | Concurrency correctness | Number of data-race reports | `go test -race ./...` | 0 | 0 |
| RRe-1-G | Write atomicity | How configuration / accounts are written | Code review: temporary file + rename | All atomic | All atomic |

## Security

| ID | Measure | Measurement function | Method | Target | Measured |
|---|---|---|---|---|---|
| SCo-1-G | Access-control coverage | Proportion of authentication-required endpoints actually protected | `web_test.go` TestAuthFlow: unauthenticated access, read-only privilege escalation | 100% | 100% (all /api requires login by default; the allowlist is only the login page and login endpoint) |
| SCo-2-G | Sensitive-data leakage | Occurrences of plaintext credentials in audit / pages | TestAuditRedactsSecrets, Masked tests | 0 | 0 |
| SIn-1-G | Audit integrity | Tamper detection rate | `audit_test.go`: modify one entry, delete one entry | 100% | 100% |
| SAc-1-G | Audit coverage | Write operations recorded / all write operations | Middleware records all non-GET requests | 100% | 100% |
| SAu-1-G | Authentication strength | Password hash iterations; lockout threshold | auth_test.go | ≥ 600,000; ≤ 5 | 600,000; 5 locks for 15 minutes |
| SRe-1-G | Known vulnerabilities | Reachable vulnerabilities | `govulncheck ./...` | 0 | 0 |

## Maintainability

| ID | Measure | Measurement function | Method | Target | Measured |
|---|---|---|---|---|---|
| MAn-1-G | Static-check issues | vet + staticcheck reports | gate.sh | 0 | 0 |
| MMo-1-G | External dependencies | Direct dependency modules | `go list -m` | ≤ 3 | 2 (x/text, modernc.org/sqlite, v2.0.0) |
| MTe-1-G | Test coverage | Statement coverage (no package excluded) | `go test -coverprofile` | Total ≥ 90%, each package ≥ 80% (gate) | Total 93.5% (2026-12-13 v2.0.0 gate measurement) |
| MTe-2-G | Code-to-test ratio | Test code lines / product code lines | `wc -l` | ≥ 1.40 (gate) | 18836 / 13406 = 1.41 (2026-12-13 v2.0.0) |

Per-package coverage (2026-12-13 v2.0.0 gate measurement): cmd/logbell 84.0%, archive 88.1%, audit 96.3%, auth 93.5%,
correlate 94.1%, health 100%, importer 94.0%, kb 90.7%, notify 98.0%, rules 97.2%, secret 84.1%,
settings 93.2%, store 91.8%, syslog 98.1%, web 89.7%.

## Requirements list (denominator of FCp-1-G)

Implemented: Syslog UDP, Syslog TCP (including octet-counting framing), GBK, vendor formats, kv/JSON fields, web server logs, event library,
rule engine (events / field conditions / proportion / grouping), fault merging, built-in login-attack rule, logic checks / backtest / shadow / health, source silence, ack / maintenance windows, rule importer, raw archiving,
notification channels, accounts and audit, HTTPS, unrecognised-log statistics, backup and restore, SQLite historical search.
Removed: SNMP polling and traffic rules, daily report, correlation settings page, dcasset integration (v2.0.0 refinement); earlier removed SNMP Trap, HTTP push, GELF, Redfish.
Not verified in production: vendor format parsing, event library, all performance numbers.
