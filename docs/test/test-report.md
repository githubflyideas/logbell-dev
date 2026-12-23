# Test completion report (referencing ISO/IEC/IEEE 29119-3)

> v2.0.0 note (2026-12-13): this report is a historical record from 2026-12-08, and scopes in it such as SNMP polling and dcasset integration were removed in the v2.0.0 refinement; for the current scope see the README and the test plan.

Report date: 2026-12-08  Version under test: the fix branch after main 9de186a (unreleased)
Conclusion: **exit criteria not yet met** — the automated gate is a necessary condition, but three acceptance items have not been done: real switch logs, production performance, and real
SNMP devices. Do not release until these three are complete.

> This report supersedes the 2026-12-04 edition. The old conclusion "exit criteria met, may release" is void: the TLS Syslog / GELF / SNMP Trap / Redfish / HTTP push entry points the old edition tested were all later removed, and numbers the old edition stated, such as log gzip compression and 75.7% coverage, do not match the current code. The old edition's defect-fix records still have
> reference value and are kept in section 3, marked as such.

## 1. Current scope (differences from the old edition)

- Only Syslog UDP + TCP is received; SNMP is active polling only, with no Trap receiving.
- The event library has 34 log events + 1 SNMP-unreachable event; events judged only by generic words (deny, timeout, etc.)
  were removed.
- Logs and alerts are stored in SQLite (FTS5 trigram full-text index + log_events event index table),
  cleaned in batches by retention days; there are no JSON Lines daily files and no gzip compression.
- When disk writing cannot keep up, drops happen at the storage queue and are counted, without blocking rules and alerting; the drop count is visible on the System page and in
  `/healthz`. (The old edition's "TCP backpressure, no drops" no longer holds.)

## 2. Gate results (scripts/gate.sh)

Gate criteria: gofmt, vet, staticcheck, govulncheck (0 reachable vulnerabilities), zero panic/TODO,
`go test -race`, direct dependencies ≤ 3 (currently gosnmp, x/text, modernc.org/sqlite — 3 in total),
total coverage ≥ 90% with each package ≥ 80%, test:code line ratio ≥ 1.40, strict frontend CSP check.

This round's measured numbers are in the quality measures document [iso25023-measures.md](../quality/iso25023-measures.md),
updated the same day as this report; the numbers in both places agree.

## 3. Defects found and fixed during testing (historical record, 2026-12-04 to 12-05)

| # | Defect | Severity | Handling |
|---|---|---|---|
| 1 | Read-only accounts could not change their own password | Medium | Password change and logout opened to any logged-in user |
| 2 | Random initial password occasionally did not meet policy | Low | Validate after generation and retry; removed modulo bias |
| 3 | Event recognition about 400 µs/line | High | Literal pre-filtering + unified lowercasing, down to about 57 µs (4-core cloud host; on the 1.5-core throttled machine the pipeline measured 390 µs — absolute values vary greatly by machine) |
| 4 | UDP logs silently dropped at high rates | High | Parallel parsing, receive buffering, drop counting. Note: the old edition's "30000 lines/second at the entry point with zero drops" measured only the receiving entry point, not the storage rate, and is void |
| 5 | Smart-analysis port statistics O(n²) and inside the lock | High | Changed to incremental statistics |
| 6 | Each TCP connection left behind a goroutine waiting to exit | Medium | context.AfterFunc, released when the connection closes |
| 7 | Log and alert file permissions 0644 | Medium | Changed to 0600/0700, with tests added |
| 8 | Multiple devices relayed through rsyslog sharing a source IP were wrongly merged | Medium | Device key changed to source IP + hostname |
| 9 | Line-card fault notifications listed only the ports at trigger time | Low | Port list refreshed during the holding period |
| 10 | Pre-filtering code called MustCompile on a variable | Low | Changed to Compile, checked by the gate |
| 11 | Language switching took effect only once | Medium | Own change records discarded after translation |
| 12 | Data race in receiving-method startup state | Medium | Changed to a locked Inputs type |
| 13 | System page script inserted in the wrong place, causing a frontend script syntax error | High | Fixed; `node --check` added to the gate |
| 14 | Dialog "Cancel" also triggered form submission | Low | Delegated buttons uniformly prevent default submission |
| 15 | Restoring a backup could record password hashes in audit details | Medium | Redaction extended with hash/salt, asserted by tests |

## 4. This round's fixes (2026-12-08)

- A 20 MB build artifact was committed to the repository by mistake: removed from the tree and .gitignore completed; it remains in history,
  and whether to rewrite history is the repository owner's decision.
- When cleaning expired data, `log_events` was deleted by log_id with no index, scanning the whole table: an index was added,
  existing databases get it automatically on open, and a regression test asserts the query plan uses the index.
- dcasset location lookup borrowed the administrator token for arbitrary queries and was usable by read-only accounts: restricted to operator and above;
  failure results are no longer cached for 60 seconds, so recovery of dcasset is visible immediately. Both have regression tests.
- `TestNormalize` really dialled UDP: changed to a pure configuration-validation unit test, with connection setup left to integration tests.
- The quality documents' three sets of figures (coverage, dependency count, package count, performance, storage method) were unified to the current code.

## 5. Performance measurements (2026-12-08, 1.5-core throttled shared machine, load 6–12, sender on the same machine)

- Disk-writing benchmark (every line different, including full-text index + event table): about 860 lines/second on 1 core, about 1440 lines/second on 2 cores.
- Parsing + events + default rules about 580 µs/line; full path including disk writing about 328 µs/line (parallel).
- Feeding 100,000 lines over TCP: 6.8 seconds to send, 137.6 seconds to drain; 95780 stored, 4220 dropped (all counted,
  reconciled), sustained about 700 lines/second, peak memory about 231 MB, database file about 88 MB.
- Search over 500,000 rows: unfiltered about 6 ms, full-text keyword 23–125 ms, event with zero hits about 6 ms;
  event hits were originally 6.4 seconds (IN subquery materialising all IDs), after switching to JOIN, on a 96,000-row database,
  1.55 seconds → within 14 ms; device filter 5.25 seconds cold cache, millisecond level warm cache.
- Conclusion: the old "10000 lines/second on 2 cores" could not be reproduced. The bottleneck is the single writer goroutine writing logs+FTS+event table row by row;
  production rates must be measured on the target host; local numbers indicate order of magnitude only.

## 6. Uncovered areas and residual risk (must be cleared or explicitly accepted before exit)

- Real switch Syslog formats and event recognition rate: tested only with public documents and hand-made examples.
- Production performance: sustained storage rate, memory, and 500,000-row historical search times must be measured on the target host;
  for lab numbers see "Not yet verified" in the README, and do not copy them.
- The full SNMP polling path is tested only when a real agent is configured (`LOGBELL_TEST_SNMP`).
- Browser automation is not in the gate; no third-party penetration test done; no dual-machine/high availability.
- Actual running of the Windows build is not verified (cross-compilation only).

## 6. Performance re-measurement (2026-12-09, shared machine with CPU throttled to about 1.5 cores, load 1–2.5, sender on the same machine)

After multi-row INSERT (logs/full-text index/event table chunked in one transaction), batch size 5000, FTS merge relaxed to
16 segments, event pre-filtering changed to pick rare literals, and guards added to vendor/KV/interface regexes:

- Disk-writing benchmark (every line different, including full-text index + event table): about 6500 lines/second.
- Parsing + events + default rules about 68 µs/line; full path including disk writing about 145 µs/line (parallel).
- Feeding 100,000 lines over TCP: 1.4 seconds to send, 12.4 seconds to drain; 100000 stored, 0 dropped,
  sustained about 8000 lines/second, peak memory about 341 MB, database file about 93 MB.
- The 2026-12-08 numbers in section 5 are superseded by this section; do not cite them again.
