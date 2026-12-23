# LogBell

<p align="center"><img src="docs/logbell-logo.svg" alt="LogBell logo" width="160"></p>

**Switch logs come in, and the important things are reported at once; backtest a rule before saving it to estimate its alert frequency in advance.**

Second identity: **raw archiving in place of rsyslog** — every log line is stored as-is in files, per device and per day, and kept long-term.

One binary file, all configuration done in the web UI, no config files to edit and no separate database to install (embedded SQLite). The console is available in [17 languages](docs/LANGUAGES.md), with light and dark following the system. It replaces the keyword-alerting part of Zabbix / Splunk / Nightingale, and nothing else of theirs.

> **Status**: v3.0.0. **Not yet accepted on real switches or a production network**; see "Not yet verified" at the end. What changed in each release is in the [changelog](CHANGELOG.md).

LogBell is inspired by **swatch**, the classic tool that watches a log as it grows and acts on a match.

## Running in 30 seconds

Download the file for your platform from [Releases](https://github.com/githubflyideas/logbell/releases) (linux-amd64, linux-arm64, darwin-arm64, windows-amd64), verify it with `SHA256SUMS` (releases also carry a Sigstore signature, an SBOM per platform and a build provenance attestation; see [SECURITY.md](SECURITY.md)), and run it directly:

```bash
./logbell
```

No arguments needed. The startup log contains three things: the console address, the temporary password for the administrator `admin` (shown only once), and the Syslog receiving address. Open the console in a browser (default `https://localhost:8080`; self-signed certificate, choose to continue when warned it is untrusted), log in with the temporary password, and change the password as prompted.

**514 is a privileged port**; on Linux a regular user cannot bind it. Pick one of three:

```bash
sudo setcap cap_net_bind_service=+ep ./logbell   # Recommended: allow low ports, then a regular user can run it
sudo ./logbell                                   # Or run as root
./logbell -syslog :5514                          # Or use a high port; the switches must then be set to 5514 too
```

Next, point your switches' Syslog at this machine; logs will appear on the console's "Live" page, and the 7 most important rules are enabled by default (device reboot, port down, BGP/OSPF neighbour loss, loop, power/fan, emergency severity), so it alerts without configuring rules first. **Full steps (including per-vendor switch configuration commands, how to verify, and how to push to DingTalk/Feishu) are in [docs/quickstart.md](docs/quickstart.md).**

## What it does

```
Switches / servers ──Syslog (UDP/TCP 514, TLS 6514)──▶ LogBell ──▶ Console alerts + 62 notification channels
                                                       └▶ Raw archive hosts/<device IP>/<date>.log
```

- **Receive**: Syslog (RFC3164 / 5424, UDP, TCP, TLS 6514), with automatic GBK detection; local log files/directories can also be tailed (read files directly when rsyslog already writes to disk).
- **Recognise**: vendor formats from Cisco, Huawei, H3C, ZTE, Juniper, Fortinet, Hillstone, etc., kv / JSON, and nginx / Apache / HAProxy / Traefik / Caddy access logs; 47 log events (port down, BGP/OSPF loss, reboot, power/fan, login failure, …) are tick-to-use, no regex to write.
- **Alert**: rules support events, field conditions, regex, severity, and device, can trigger on "≥ M times within N minutes" or on a proportion, and can be grouped and silenced. Every hit notifies on its own — nothing is held back or merged away; bulk port-down after a reboot or a line-card fault is recognised and marked as a related incident in the console, and a board-failure judgement is sent as an extra alert on top of the per-port ones; login brute force is a built-in rule template, enabled by ticking it. Source silence detection is off by default: only after you pick a fixed duration for a source does going quiet leave an ordinary info record in the console, and it is never pushed to notification channels.
- **SNMP probe (optional)**: on the "SNMP probe" page an admin can add switches by SNMPv2c (default) or SNMPv3 USM (username, MD5/SHA auth, DES/AES priv); LogBell discovers interfaces, polls the ticked ports' counters, and alerts on traffic spikes/drops against a rolling median baseline (percent and/or absolute Mbps thresholds, a floor so idle ports stay quiet, confirm count, recovery alert). Alerts use the normal path, so ack and maintenance windows apply. Community strings and v3 passwords stay on this machine, sealed with `secret.key` and never shown back. Nothing is polled until a device is added. The "Monitored ports" page lists every saved port with monitoring on across devices, with filters and sortable columns; when a port has no traffic number yet, the cell says why (poll failed, waiting for samples, and so on) instead of a bare dash.
- **Notify**: 62 notification channels (DingTalk, Feishu, WeCom, Telegram, Slack, Discord, Teams, email, Webhook, PagerDuty, Datadog, WhatsApp, etc.), configured on the "Notification channels" page; permanent failures are not retried, rate limiting waits as the service requires, and overlong messages are truncated automatically. The generic Webhook matches Unagikuma's custom webhook: method (POST/PUT/GET), body preset (application/json, multipart/form-data, or custom content), content type (json/form/text), body template with ready examples (WeCom app/bot, DingTalk, Feishu, Slack, Discord, Telegram, generic JSON) including Uptime Kuma syntax (`{% if heartbeatJSON.status == 1 %}`, `{{ monitorJSON.name }}`, `{{ heartbeatJSON.msg }}`), success-match, custom headers, proxy, CA file, and skip-certificate-verification.
- **Store**: every log line is written as-is to `data/hosts/<device IP>/<date>.log`, compressed after the day ends with a SHA-256 recorded, and **not deleted automatically** (the Cybersecurity Law requires retention of no less than six months); it alerts when free disk falls below 20%, and only below 5% deletes the oldest day and raises a critical alert.
- **Search**: recent logs and alerts (90 days by default) are in SQLite, searchable by time, device, severity, event, and keyword (full-text index); for older logs, use `zgrep` on the archive files.
- **Manage**: administrator / operator / read-only roles, login lockout, a hash-chained audit log; one-click backup and restore in the web UI.
- **Watches itself**: if LogBell itself drops logs (receive queue full, disk writes falling behind) or a database/archive write fails, it raises one alert about itself through the same notification channels, and a recovery alert after a minute with no new losses. Data loss is never hidden.

## Rules: try first, then go live

The cost of a wrong rule is being woken at night, so rules have several safeguards:

- **Built-in templates with explanations**: "Common rules" on the rules page lists 54 templates as strips (21 generic + 33 vendor-specific), labelled with their matching keywords and a brief description; the 7 enabled by default on a new install are marked. The rule editor has an automatically generated "Rule explanation" that states how it triggers (generated from the rule itself, so it cannot disagree with the actual logic).
- **Checks on save**: self-contradictory conditions, always-triggering rules, redundancy, duplication of an existing rule, and field names that look misspelled all produce a warning (not a block).
- **Backtest**: before saving, try the rule against the last 1 hour / 24 hours / 7 days of historical logs to see how many lines it would match and how many times it would trigger. Trigger count is not the same as actual notification count; merging, shadow mode, acknowledgement, maintenance windows, and delivery results all affect notifications.
- **Shadow mode**: evaluates and records alerts as usual, but sends no notifications; observe for a while, then promote to live.
- **Rule health**: the rules page flags rules that have never matched, trigger too often, or have been accumulating in shadow mode too long.
- **Alert handling**: acknowledgement (ack) covers only the acknowledged alert by default, so later firings still notify; the acker may explicitly pick a silence duration (e.g. 10 minutes) to hold repeats, and recovery inside a silence clears it; maintenance windows can be created, during which alerts are recorded as usual but do not notify, and normal operation resumes automatically at expiry.


## Recovery boundaries of file tailing

- The offset represents the position already submitted to the processing queue; an abnormal power loss can still lose or duplicate processing. Offset write failures are shown as errors and retried. If an existing offset is unreadable or corrupt, file input pauses; repair `file_offsets.json` or restore it from backup, then restart. Deleting the offset makes the first scan start from the end of existing files.
- On platforms that support file identity, ordinary rename rotation tries to back-read the tail of `.1` in the same directory. Immediate compression, several rotations in quick succession, and rapid growth after truncation can still cause misses. Delay compression and keep the source logs.
- A single line with no newline within the first 8 MiB is skipped whole; the `oversized` counter in file-tailing status records overlong lines seen in this run, and the remaining fragment does not alert as a standalone log.

## Replacing rsyslog for central collection

What LogBell replaces is "the rsyslog server dedicated to collecting switch and server logs": receiving (UDP/TCP/TLS), storing raw files per device per day, alerting, and searching are all in the one program.

- **It does not replace the local rsyslog / journald.** The system logs of the server running LogBell are still managed by the system's own rsyslog or journald; do not uninstall them. If you also want to see them in LogBell, have the local rsyslog forward them (`*.* @127.0.0.1:514`; if rsyslog occupies 514, run LogBell with `-syslog :5514` and forward to `@127.0.0.1:5514`).
- **Swap directly on the old rsyslog collection server:** it occupies 514, and LogBell will say so at startup. Turn off rsyslog's remote receiving (only that item; local logs are unaffected), then start LogBell:

  ```sh
  sudo ss -lunp 'sport = :514'          # Confirm rsyslog is the one occupying it
  sudo grep -rn 'imudp\|imtcp' /etc/rsyslog.conf /etc/rsyslog.d/
  # Comment out the lines found, such as module(load="imudp") / input(type="imudp" port="514") (old style: $ModLoad imudp / $UDPServerRun 514), by prefixing #
  sudo systemctl restart rsyslog
  ```

  The log server address on the switches does not need to change. The old per-device files rsyslog wrote remain where they were (usually something like /var/log/remote/); search them with zgrep as before when needed.
- **It does not forward onward.** If you already have a SIEM or an upstream log platform and need further forwarding, keep rsyslog in front of LogBell to distribute.


## Upgrading

Swap only the binary and leave the data directory alone. Version 3.0.0 is the first release of the English code base: data directories written by earlier releases are not supported, so start with an empty one. What stays compatible from 3.0.0 on is in [COMPATIBILITY.md](COMPATIBILITY.md).

## Parameters

Normally none are needed. They matter only when a port is taken or data must live elsewhere. Most parameters have a corresponding environment variable (exceptions are marked —), and the parameter takes precedence; `./logbell -h` is the same documentation.

| Parameter | Environment variable | Default | Description |
|---|---|---|---|
| `-web` | `LOGBELL_WEB` | `:8080` | Web console address |
| `-syslog` | `LOGBELL_SYSLOG` | `:514` | Syslog listener (UDP+TCP) |
| `-data` | `LOGBELL_DATA` | `./data` | Data directory; a relative path is resolved against the working directory at startup |
| `-retention` | `LOGBELL_RETENTION` | `90` | Days the database (searchable in the web UI) is kept; 0 means no cleanup. The per-device raw archive is unaffected and kept long-term |
| `-tls` | `LOGBELL_TLS` | `auto` | `auto` self-signed; `cert` uses `-cert`/`-key`; `off` HTTP only (not recommended). Normally set it in the web UI under "System → Overview → Console HTTPS"; if the parameter is given, it is locked and the web UI cannot change it |
| `-http` | — | off | HTTP only, equivalent to `-tls off` and locks the web setting (not recommended) |
| `-cert` / `-key` | `LOGBELL_CERT` / `LOGBELL_KEY` | empty | Real certificate and private key (PEM), given as a pair |
| `-user` / `-password` | `LOGBELL_USER` / `LOGBELL_PASSWORD` | `admin` / random | Initial administrator, effective only on first startup; command-line parameters are visible in the process list, so choose a strong password if you set one yourself |
| `-version` | — | — | Print the version and exit (builds from a git checkout add the source commit on a second line) |
| `-log-format` | `LOGBELL_LOG_FORMAT` | `text` | `json` for structured logs, convenient for Loki and ELK |

Rules and notification channels are all configured in the console; there is no config file to edit.

## Console HTTPS

HTTPS by default: a self-signed certificate is generated automatically on first startup; choose to continue when the browser warns it is untrusted, or download the certificate under "System → Overview → Console HTTPS" in the console and import it into the system trust store, and the warning disappears. The mode is changed in the web UI and **takes effect immediately on the same port, with no restart**:

- **Self-signed (default)**: zero configuration. Plain HTTP access to the same port shows an explanatory page.
- **Upload your own certificate**: paste the PEM certificate (including the intermediate chain) and private key; after checking the pairing, validity period, and key strength, it is saved. The private key is stored only in the local data directory (0600) and is not shown again. With redirect enabled, plain requests get a 308 redirect to HTTPS, and HSTS is sent.
- **Let's Encrypt automatic certificate**: enter a public domain name and email, and issuance and renewal happen automatically. The prerequisites are that the domain resolves to this machine and that external port 80 or 443 can be forwarded to the console port (port forwarding on the router/firewall); an IP address and localhost cannot be issued for, so use self-signed there.
- **Off (HTTP only)**: passwords and sessions travel in plaintext; use only on a trusted network or behind a reverse proxy. Switching in the web UI asks for confirmation again.

A setting saved in the web UI wins over the default. When startup parameters `-tls`/`-cert`/`-key`/`-http` (or the corresponding environment variables) are given explicitly, the mode is locked and the web UI can only view it. API: `GET/PUT /api/v1/web-tls` (administrator), `GET /api/v1/web-tls/cert` downloads the current certificate.

## Local file tailing

If rsyslog already writes logs to disk, LogBell can tail those files instead of receiving Syslog: in the console under "System → Receive → Local log files", enable it and enter one path or glob per line (for example `/var/log/remote/**/*.log`; `**` matches subdirectories). Offsets are kept in `data/file_offsets.json` so restarts resume where they left off; see "Recovery boundaries of file tailing" above.

## Receiving methods

| Method | Default port | Description |
|---|---|---|
| Syslog UDP + TCP | 514 | TCP supports newline and octet-counting framing. **No authentication and no encryption**; use a firewall to allow only your device network segments |
| Syslog over TLS | 6514 (on by default) | RFC 5425. Uses the `-cert`/`-key` startup certificate if given, otherwise its own self-signed `tls.crt` in the data directory (not the console certificate uploaded in the web UI or issued by Let's Encrypt); the "System" page shows its SHA-256 fingerprint — verify it matches on the device before trusting it. mTLS can be enabled to require client certificates. If the port is taken, only this path is disabled; UDP/TCP continue as usual |

TCP / TLS connections are capped (2000 in total, 200 per source), so one source cannot exhaust all connections.

## Operations

- **Health checks**: `GET /healthz` (no login; 200 when normal, 503 listing the failed items when unavailable), `GET /readyz` (fatal items only, suitable as a readiness probe).
- **Version**: `GET /api/v1/version` (no login).
- **API**: everything is under `/api/v1/`; see `GET /api/v1/openapi.json` (login required). Call it with a console login session.
- **Disk write failures are not ignored**: they are logged, counted, and make `/healthz` return 503; when disk writes cannot keep up, logs are dropped and counted, and the drop count is visible on the "System" page and in `/healthz`. LogBell also raises an alert about itself through the notification channels when it starts losing logs or failing writes, and a recovery alert once it stops.
- **Stopping**: on SIGTERM / Ctrl-C, queued logs are processed before the database is closed, exiting within 10 seconds.
- **Forgot the administrator password**: stop LogBell, delete `data/users.json` (only accounts are deleted; configuration and logs remain), and start it again; it recreates the initial administrator (`admin`, or the `-user` / `LOGBELL_USER` name if set) as on first startup and prints a temporary password.

## Data directory

```
data/                  permissions 700
├── hosts/             raw archive, kept long-term
│   ├── 10.0.0.1/2026-12-09.log.gz   one file per device (by source IP) per day, compressed after the day ends
│   ├── 10.0.0.1/2026-12-10.log      today's, appended in real time; one line per entry: receive time, source IP, raw text
│   └── SHA256SUMS                   checksums of the compressed files; sha256sum -c SHA256SUMS verifies they are unmodified
├── logbell.db         alerts and settings data (SQLite, WAL)
├── logs/              logs, one file per week, in year/month directories (e.g. 2026/12/2026-12-07.db; the filename is the UTC date of that week's Monday); a fully expired week is deleted as a file, instantly
├── settings.json      all configuration saved in the web UI; credentials (notification credentials such as Webhook URLs and signing secrets) are AES-GCM encrypted
├── secret.key         credential encryption key (permissions 600). Must travel with the instance when migrating, or when restoring another instance's backup
├── users.json         accounts (PBKDF2 hashes)
├── audit.jsonl        audit log (hash chain)
├── tls.crt / tls.key  automatically generated self-signed certificate
├── web-tls-upload.crt / .key  certificate and private key uploaded in the web UI (private key permissions 600; present only if used)
├── file_offsets.json  local file-tailing offsets (present only if file tailing is used)
├── portmon.json       SNMP probe config; community strings and v3 passwords sealed with secret.key (permissions 600; present only if the SNMP probe is used). Not included in the web UI backup, so copy it, with secret.key, when migrating
└── acme-cache/        Let's Encrypt certificate cache (permissions 700; present only if used)
```

Backup files contain credentials; keep them at the same level of protection.

## Building from source

Requires Go 1.27.5 or later (earlier patch versions have publicly disclosed standard-library vulnerabilities):

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(git describe --tags)" -o logbell ./cmd/logbell
```

Release gate `scripts/gate.sh`: action pins, gofmt, vet, staticcheck, errcheck (Linux, Windows, macOS), govulncheck, zero panic / TODO, `-race` tests, dependency count, coverage (total ≥ 90%, each package ≥ 80%), and a strict frontend CSP check. CI runs the full gate on Linux, tests on Windows, and drives the web console in a real browser: `node scripts/e2e/run.cjs ./logbell` (after `npm ci --prefix scripts/e2e`) does every main task through the interface and fails on a script error or when console script coverage drops below its floor. How the pieces fit together is in [docs/architecture.md](docs/architecture.md), with decisions in [docs/adr](docs/adr) and the [threat model](docs/threat-model.md). See the quality self-assessment in [docs/quality](docs/quality) and the test plan and report in [docs/test](docs/test). For security issues, see [SECURITY.md](SECURITY.md).

## Not yet verified

The following have only unit tests and lab data and have not run in a real data centre; confirm them yourself before going live:

- **Vendor log format parsing and event-library recognition rate**: tested only with public documents and hand-made examples. Real logs that are not recognised appear on the "Unrecognised logs" page, and can be fed back from there.
- **Performance**: measured on 2026-12-09 on a shared virtual machine (CPU throttled to about 1.5 cores, sender and LogBell on the same machine; the numbers indicate order of magnitude only): with every log line different, sustained disk writing was about 6500 lines/second; feeding 100,000 lines over TCP took 1.4 seconds to send and 12.4 seconds to drain, with 100000 stored, 0 dropped, and peak memory about 341 MB. Historical search over 500,000 rows: full-text keyword 23–125 ms. **Do not copy these numbers; measure at your real rate on your host before going live.**
- **Windows and macOS**: Windows has CI tests but has not run for a long time on real hardware; macOS has only been cross-compiled.
- The self-assessment in `docs/quality` only states "covered by tests"; it is not a production acceptance conclusion.
