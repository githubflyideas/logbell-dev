# Architecture

Logbell is one static Go binary that receives Syslog, matches it against alert rules, sends notifications and keeps every line. It has no external services: state lives in one data directory.

## Data flow

```
 devices ──UDP/TCP 514, TLS 6514──▶ syslog ──▶ parse + events ──▶ rules ──▶ correlate ──▶ notify ──▶ 62 channels
 rsyslog files ──tail───────────────▲              │                         │
                                                   ├──▶ archive  data/hosts/<ip>/<date>.log[.gz]
                                                   └──▶ store    data/logs/<week>.db, data/logbell.db (alerts)
 browser ──HTTPS──▶ web (console + /api/v1) ──▶ store, settings, auth, audit
```

1. **Receive** (`internal/syslog`): UDP, TCP (newline and octet-counting framing) and TLS listeners, plus file tailing. Connections are capped (2000 total, 200 per source). Text is decoded (UTF-8, or GBK/GB18030 when detected).
2. **Parse and recognise** (`internal/syslog`, `internal/kb`): RFC 3164/5424 headers, vendor formats, key-value and JSON bodies, web server access logs; then the 47 named events (port down, BGP loss, ...).
3. **Archive** (`internal/archive`): every line, recognised or not, is appended to the per-device daily file before anything can drop it from the database path. Yesterday's files are gzipped and their SHA-256 recorded.
4. **Store** (`internal/store`): logs go to weekly SQLite shards with a full-text index; alerts, acknowledgements, mutes and rule health live in `logbell.db`. A bounded queue sits in front of the disk: when it is full, lines are dropped from the database (never from the archive) and counted.
5. **Rules** (`internal/rules`): single-line matching, "at least M in N minutes" windows, proportions, cooldown, shadow mode.
6. **Correlate** (`internal/correlate`): recognises incidents (a reboot, a line card, a bulk outage) and marks related alerts with the incident title for grouping. Marking never suppresses an alert. The digest (`aggregator.go`) collects alerts of the same device and rule for 15 seconds and sends them as one message that lists every target; it can be switched off.
7. **Incidents** (`internal/store`): everything one rule reports about the same thing is one incident. A log that says the port, neighbor or other named fault is back ends it, as does the log an "expected but absent" rule was waiting for. An incident nothing can end closes after 24 hours without another alert; one whose recovery log never came closes after 7 days.
8. **Notify** (`internal/notify`): per-channel senders with retry (5 s, 30 s, 2 min), rate-limit waiting and truncation; a channel that stays down is reported through the others.
9. **SNMP probe** (`internal/portmon`, optional): polls ticked ports and alerts on link, traffic and reachability. After a device restarts it follows its ports by name, because their numbers can change. Its alerts are also stored as logs of the device (input `snmp`); they are not written to `data/hosts`, which holds only what devices sent.
10. **Web** (`internal/web`): the embedded console (static files, strict CSP, no inline script) and the JSON API, with CSRF and Origin checks, role checks and audit on every change. Lists that are saved as a whole (rules, channels, SNMP devices) carry an ETag, so one administrator cannot undo another's change.

## Packages

| Package | Responsibility | Depends on |
|---|---|---|
| `cmd/logbell` | Flags, startup order, shutdown, wiring | everything below |
| `internal/syslog` | Listeners, framing, decoding, parsing, events | `kb` |
| `internal/kb` | Vendor log reference library (data) | — |
| `internal/rules` | Rule model, matching, windows, cooldown | `syslog` |
| `internal/correlate` | Incident recognition (marking only, never suppressing) and the alert digest | `rules` |
| `internal/notify` | Channels and delivery | — |
| `internal/archive` | Raw per-device files, compression, checksums | — |
| `internal/store` | SQLite: log shards, alerts, statistics | `syslog` |
| `internal/settings` | `settings.json`: rules, channels, receive and TLS settings | `rules`, `notify`, `secret` |
| `internal/secret` | AES-GCM encryption of stored credentials (`secret.key`) | — |
| `internal/auth` | Accounts (`users.json`), passwords, lockout, sessions | — |
| `internal/audit` | Hash-chained audit log (`audit.jsonl`) | — |
| `internal/health` | `/healthz` and `/readyz` aggregation | — |
| `internal/web` | Console, API, HTTPS modes, backup/restore | all of the above but `cmd` |

Dependencies point one way; nothing under `internal/` imports `cmd`. Direct third-party modules: `modernc.org/sqlite` (pure-Go SQLite), `golang.org/x/text` (GBK decoding), `golang.org/x/crypto` (ACME). The gate allows at most three.

## Where state lives

Everything is in the data directory (`-data`, default `data/`): configuration in `settings.json` and SNMP devices in `portmon.json` (credentials encrypted with `secret.key`), accounts in `users.json`, audit in `audit.jsonl`, alerts in `logbell.db`, logs in `logs/`, raw lines in `hosts/`. JSON files are written atomically (temporary file, fsync, rename).

## Failure behaviour

- A disk write failure is logged, counted and turns `/healthz` to 503; it is never ignored. The `errcheck` step of the gate keeps it that way.
- A full queue drops database writes and counts them; alerting and the archive keep going.
- A panicking HTTP handler returns 500 without the panic text; the process keeps running.
- On SIGTERM, queued lines are processed before the database closes, within 10 seconds.

## Decisions

Larger decisions and their reasons are recorded in [adr/](adr/).
