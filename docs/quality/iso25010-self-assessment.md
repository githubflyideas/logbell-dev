# Logbell product quality self-assessment (ISO/IEC 25010:2023)

> Nature: a conformance-style self-assessment against the standard, not third-party certification. Every conclusion comes with reproducible evidence (tests, scripts, measured data);
> what cannot be done is written under "gaps", not glossed over. For measurement methods see [iso25023-measures.md](iso25023-measures.md),
> and for the test process see [../test/test-plan.md](../test/test-plan.md) and [../test/test-report.md](../test/test-report.md).
>
> Version: v2.2.11 plus the unreleased fixes on top of it (errcheck gate, signed releases, dcasset link)  Assessment date: 2026-12-16 (first assessment 2026-12-08)

## Rating scale

| Conclusion | Meaning |
|---|---|
| Tested | Automated tests or local measured data exist, checked continuously by the gate; **does not mean verified in production** |
| Partially tested | Implemented, but lacking automated regression coverage or measured only once locally |
| Gap | Not implemented or evidence insufficient; listed in the improvement plan |

## 1. Functional suitability

| Sub-characteristic | Conclusion | Evidence |
|---|---|---|
| Functional completeness | Partially tested | Syslog UDP/TCP/TLS (RFC3164/5424/6587/5425); vendor formats, web server logs, 47 log events (those judged by generic words alone were removed), rule engine, fault merging, 62 notification channels, raw archiving. Gap: vendor formats and the event library have not been verified against production logs |
| Functional correctness | Partially tested | Per-vendor sample tests in `internal/syslog`, `events_test.go`, and `defaults_test.go` assert against real log samples item by item; equivalence between pre-filtering and the original regex has toggle-comparison tests and fuzz tests |
| Functional appropriateness | Partially tested | Event dropdown selection instead of hand-written regex; fault merging combines the dozens of alerts caused by a reboot/line-card fault into one (on by default, no setting) |

## 2. Performance efficiency

| Sub-characteristic | Conclusion | Evidence |
|---|---|---|
| Time behaviour | Not verified | Measured 2026-12-09 on a shared machine (CPU throttled to about 1.5 cores, load 1–2.5): full path including disk writing about 145 µs/line (`BenchmarkHandler`); parsing + events + default rules about 68 µs/line (`BenchmarkPipeline`) |
| Resource utilisation | Not verified | Peak memory about 341 MB when feeding 100,000 lines over TCP (same conditions); single binary; unrecognised-log statistics memory is capped (500 sources × 5 samples) |
| Capacity | Not verified | Sustained disk writing about 6500 lines/second (`BenchmarkWriteToDisk`, every line different, including full-text index and event table, same conditions); feeding 100,000 lines over TCP drained in 12.4 seconds with zero drops, sustained about 8000 lines/second. Beyond that: UDP drops at the receive queue and counts; when disk writing cannot keep up, drops at the storage queue and counts (without blocking alerting); both numbers are shown on the System page and in `/healthz` |

## 3. Compatibility

| Sub-characteristic | Conclusion | Evidence |
|---|---|---|
| Co-existence | Tested | Single static binary, no dependency on system libraries or a database; all ports configurable |
| Interoperability | Partially tested | Standard protocols (Syslog UDP/TCP/TLS); generic Webhook outputs structured JSON; automatic GBK/GB18030 detection. The external API is versioned (/api/v1), has OpenAPI documentation, and uses session-cookie authentication (API tokens were removed in v2.1.1). What stays stable between releases is written down in [COMPATIBILITY.md](../../COMPATIBILITY.md). IP addresses can link to dcasset (link only, no API calls) |

## 4. Interaction capability

| Sub-characteristic | Conclusion | Evidence |
|---|---|---|
| Recognisability / learnability | Partially tested | Fully Chinese interface; the rule "try it" view shows the parse result, events, fields, and matched rules |
| Operability | Partially tested | All configuration is done in the web UI and takes effect on save, with no restart |
| User error protection | Tested | The server validates all configuration (invalid regex, duplicate rule names, and invalid channel parameters are rejected with a reason in Chinese); the last administrator cannot be deleted |
| Self-descriptiveness | Partially tested | 20 of 35 events carry a recognition-basis hint, the rest are self-evident from their names (gap: not fully covered); alerts include details and the merging reason |
| Inclusivity / accessibility | Partially tested | Interface in 17 languages (Arabic and Urdu right to left), 5 themes (including high contrast). Gap: no WCAG assessment done |

## 5. Reliability

| Sub-characteristic | Conclusion | Evidence |
|---|---|---|
| Faultlessness | Tested | Full `-race` test suite; parser and TCP framing fuzz tests (millions of inputs, no crashes, no infinite loops) |
| Availability | Partially tested | Web handler exceptions are caught as 500 and do not exit the process. Gap: no dual-machine / high availability |
| Fault tolerance | Tested | Logs in any format can be stored (plain text at worst); under UDP overload, drops are counted; when disk writing cannot keep up, drops at the storage queue are counted without blocking alerting (the old TCP backpressure was changed to drop-and-count) |
| Recoverability | Partially tested | Configuration and accounts are written atomically (temporary file + rename), so power loss does not corrupt them; alerts and audit recover after restart; web backup/restore covers all configuration and accounts, fully validated before restore with no changes on failure, and account restore requires at least one usable administrator (`TestBackupRestore`) |

## 6. Security

| Sub-characteristic | Conclusion | Evidence |
|---|---|---|
| Confidentiality | Tested | HTTPS by default (TLS 1.2+, forward-secret AEAD suites); notification credentials and Webhook tokens are masked in the web UI and redacted in audit; data directory 0700, files 0600 (tested) |
| Integrity | Tested | Audit log SHA-256 hash chain; tampering / deletion / insertion can all be located (`audit_test.go`); CSRF token + SameSite=Strict |
| Non-repudiation | Tested | Logins, configuration changes, and privilege-escalation attempts are all recorded in audit, with user, IP, time, and redacted change content |
| Accountability | Tested | Audit can be viewed in the web UI with one-click hash-chain verification |
| Authenticity | Tested | PBKDF2-SHA256 with 600,000 iterations; 12-character, three-class password policy; 5 consecutive failures lock for 15 minutes; forced password change at first login; session idle timeout 30 minutes / absolute 12 hours |
| Resistance | Partially tested | Release integrity: actions pinned by commit SHA, SBOM, SLSA provenance and a Sigstore signature over `SHA256SUMS` (see SECURITY.md); threat model in [../threat-model.md](../threat-model.md). Security response headers (CSP, X-Frame-Options, etc.); CSP forbids inline scripts and style blocks (pages have no inline event handlers, checked by the gate); request body capped at 1MB; govulncheck reachable vulnerabilities 0. Gap: no third-party penetration test done |

## 7. Maintainability

| Sub-characteristic | Conclusion | Evidence |
|---|---|---|
| Modularity | Tested | 13 internal packages + cmd entry point, single responsibilities, one-way dependencies (syslog ← rules ← correlate ← web); see [../architecture.md](../architecture.md) and the decision records in [../adr](../adr). Gap: a few long functions remain (condition matching in rules, `run` in cmd/logbell) |
| Reusability | Partially tested | Parsing, rules, and correlation are pure-logic packages with no network dependency |
| Analysability | Tested | gofmt / vet / staticcheck / errcheck (Linux, Windows, macOS) all clean, so no error is silently dropped; zero TODO / FIXME |
| Modifiability | Tested | 3 direct dependencies (x/crypto for ACME, x/text, modernc.org/sqlite); the gate enforces ≤ 3 |
| Testability | Tested | Total coverage 91.7% (no package excluded, gate measurement 2026-12-16), each package ≥ 80% enforced by the gate; test:code line ratio 1.43, enforced ≥ 1.40 |

## 8. Flexibility

| Sub-characteristic | Conclusion | Evidence |
|---|---|---|
| Adaptability | Partially tested | Linux / macOS / Windows all cross-compile; parameters via command line or environment variables |
| Scalability | Tested | Rules, event conditions, and field conditions are all adjusted in the web UI; fault-merging parameters are fixed by the product, not pushed onto users; processing parallelism scales with CPU core count |
| Installability | Tested | Single binary; certificate and initial administrator generated automatically on first startup |
| Replaceability | Partially tested | Logs and alerts are stored in SQLite and can be cleaned by retention days; configuration and accounts are JSON files. Gap: no generic-format export |

## 9. Safety (new in the 2023 edition)

A monitoring system does not itself control a physical process; the safety risk is mainly "what should have been reported was not", causing operators to miss a fault, and the monitoring affecting the monitored devices.

| Sub-characteristic | Conclusion | Evidence |
|---|---|---|
| Operational constraint | Tested | Only receives logs, never actively connects to devices; TCP/TLS connection count is capped, with a per-source cap |
| Risk identification | Tested | Log drops are always counted and shown; audit-log verification failure alerts at startup and is recorded in audit |
| Fail safe | Tested | Every alert hit is recorded in full; alerts of the same device and rule within 15 seconds are notified as one message that lists them all, and a digest that cannot be saved is sent at once. Incident recognition only marks related alerts. Notification failures retry after 5 seconds / 30 seconds / 2 minutes, and if still failing, a "notification channel down" message is sent through other channels, with another notification on recovery (`TestRetryAndChannelDown`) |
| Hazard warning | Partially tested | When no password is set or HTTPS is not enabled, the startup log warns explicitly |
| Safe integration | Partially tested | `/healthz` no-login health check (200 when normal, 503 when unavailable) for existing monitoring systems to probe Logbell itself. By decision there is no built-in heartbeat message; liveness depends on external monitoring probes |

## Improvement plan (ordered by risk)

1. (Done) Notification retry and channel-down alerting, /healthz
2. (Removed in v2.0.0) SNMP polling and traffic rules, daily report, correlation settings page, dcasset integration: refinement subtraction, leaving only log keyword alerting and raw archiving. The dcasset integration later returned as a link only ([ADR 0004](../adr/0004-dcasset-link-only.md))
3. (Done) Backup / restore. Note: the old documentation's "past logs automatically gzipped" and "saved as JSON Lines" never existed and have been corrected
4. (Done) Frontend scripts externalised, unsafe-inline removed from CSP
5. (Done) Unrecognised-log statistics
6. (Done) Coverage gate total ≥ 90%, each package ≥ 80%
7. Integrity digests for log data files (the same tamper resistance as audit)
8. Verify vendor parsing, the event library, and performance with real data-centre logs
9. (Done, unreleased) errcheck in the gate; signed releases with SBOM and provenance; actions pinned by SHA
10. (Done, unreleased) Crash test: `TestCrashMidWriteLosesNothingCommitted` kills a writing process five times; everything flushed survives and the audit chain verifies
11. (Done, unreleased) A self-alert when logs are dropped or disk writes fail, pushed through the notification channels (`cmd/logbell/selfguard.go`)
12. Protect main with a ruleset (required review and status checks)
13. (Done, unreleased) Split `main.run` and `condPair` into small functions
14. Error codes on user-facing errors: not done. Messages are Chinese sentences that already say what to do; codes would only help once there are many users searching for them
15. Users and settings into SQLite: not done. Today they are JSON files that old releases read and backups copy as files; moving them would break downgrade and the frozen upgrade fixtures for no user-visible gain
