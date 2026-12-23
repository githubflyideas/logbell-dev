# Test plan (referencing ISO/IEC/IEEE 29119-3 test plan)

## 1. Scope

Item under test: the LogBell single binary and its web console.
Included: log receiving and parsing, event recognition, rule engine, fault merging, notification, raw archiving, accounts / permissions / audit, web API.
Not included: browser compatibility matrix, third-party penetration testing (listed in later plans).

## 2. Risks and test focus (risk-based testing)

| Risk | Impact | Likelihood | Countermeasure |
|---|---|---|---|
| Missed alert: a vendor format is not recognised and the alert does not trigger | High | Medium | Assertions on real log samples per vendor; the "try it" page; unrecognised-log statistics ("System" page, raw text attached per source) |
| False-alert storm: a reboot / line-card fault produces hundreds of pushes | Medium | High | Fault-merging unit tests (line card, reboot, neighbours, multiple hosts on one IP) |
| Silent log loss under overload | High | Medium | Load testing; drop counting |
| Malicious / malformed input causes a crash | High | Medium | Parser and framing fuzz tests |
| Unauthorised configuration change, credential leakage | High | Medium | Web security tests, redaction tests, permission tests |
| Audit records tampered with unnoticed | High | Low | Hash-chain tamper-detection tests |
| Concurrent data races | Medium | Medium | Full `-race` suite |

## 3. Test levels and techniques

| Level | Technique | Tools / location |
|---|---|---|
| Unit | Equivalence classes, boundary values (windows, thresholds, lockout counts, password length), example-based | `go test`, each package's `*_test.go` |
| Component integration | Web API end to end (httptest + Cookie) | `internal/web/web_test.go` |
| System | Real binary + UDP sending + fake notification receiver | Load tests, fault-merging scenario end to end; see the test report |
| Non-functional | Performance benchmarks, load, fuzzing, race detection, static analysis, vulnerability scanning | `-bench`, `-fuzz`, `-race`, staticcheck, govulncheck |

## 4. Entry and exit criteria (release gate)

Exit criterion = `scripts/gate.sh` passes in full; any single failure blocks release:

1. gofmt shows no diff; go vet and staticcheck report no issues
2. govulncheck reachable vulnerabilities are 0
3. Product code has zero `panic(` and zero TODO / FIXME; `regexp.MustCompile` is used only for literals
4. `go test -race` passes in full
5. Direct dependencies ≤ 3 (exceeding requires review)
6. Total statement coverage ≥ 90%, each package ≥ 80% (all packages counted, none excluded); test:code line ratio ≥ 1.40

In addition, performance-related changes must include a benchmark comparison, and parsing-related changes must run `FuzzParse` for at least 60 seconds.

## 5. Test environment

Linux x86_64, Go 1.27.5 toolchain;
fake notification receiver (a local HTTP service recording request bodies); Chromium + Playwright for page screenshot checks.

## 6. Roles

The developer is the test executor; the gate script is the final arbiter, and manual waivers are not allowed.

## 7. Test deliverables

This plan, the test report ([test-report.md](test-report.md)), gate output, and the quality self-assessment and measures documents.
