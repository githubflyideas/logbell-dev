# Threat model

Scope: a Logbell instance on a management network, receiving Syslog from network devices and servers and serving its console to operators. Method: STRIDE per entry point. Each threat lists the control that exists today and what is left to the operator.

## Assets

1. Alerting that fires when it should (a missed alert is the main safety risk).
2. The raw log archive and its integrity (often kept for legal retention).
3. Notification credentials (webhook URLs, signing secrets, SMTP passwords) in `settings.json`.
4. Accounts, sessions and the audit log.
5. The host itself (Logbell must not become a way in).

## Trust boundaries and entry points

| Entry point | Who reaches it | Authenticated |
|---|---|---|
| Syslog UDP/TCP 514 | Any host that can route to it | No (protocol has none) |
| Syslog TLS 6514 | Devices with TLS, optionally mTLS | Optional client certificate |
| Tailed files | Local rsyslog writing to disk | Filesystem permissions |
| Console and `/api/v1` | Operators' browsers and scripts | Session cookie, roles |
| `/healthz`, `/readyz`, `/api/v1/version` | Monitoring systems | No, by design (no sensitive content) |
| Outbound notifications | Logbell to chat, mail and webhook services | Per-channel credentials |
| ACME (optional) | Let's Encrypt to port 80/443 | ACME protocol |

## Threats and controls

| STRIDE | Threat | Control today | Left to the operator |
|---|---|---|---|
| Spoofing | Forged Syslog from any host to trigger or hide alerts | Source IP recorded on every line; TLS with mTLS can require device certificates; unknown formats still stored | Firewall 514 to device subnets; use TLS/mTLS where devices support it |
| Spoofing | Stolen or guessed console password | PBKDF2-SHA256 600k iterations; 12-character three-class policy; lockout after 5 failures for 15 minutes; forced change at first login; idle and absolute session timeouts | Keep HTTPS on; strong admin password |
| Tampering | Editing archived logs to hide an event | Daily SHA-256 in `hosts/SHA256SUMS`; directory 0700, files 0600 | Copy the archive off-host if tampering by a host admin is in scope |
| Tampering | Editing the audit log | SHA-256 hash chain, verified at startup and on demand; failures alert | Same as above |
| Tampering | Cross-site request changing rules | CSRF token plus Origin check, SameSite cookie, strict CSP with no inline script, frame-ancestors none | — |
| Repudiation | An operator denies a change | Every change and every denied attempt is audited with user, IP, time and a redacted diff | — |
| Information disclosure | Credentials leaking from config, backups, UI or audit | AES-GCM with `secret.key` (0600); masked in the UI; redacted in audit; backups carry no plaintext secrets. SNMP community strings and v3 passwords in `portmon.json` are sealed with the same key (older plaintext is sealed on first start), masked in the UI and never returned by the API; `portmon.json` is not part of the web UI backup, so copy it with `secret.key` when migrating | Protect backups like the data directory; move `secret.key` with the instance |
| Information disclosure | Sniffing console traffic | HTTPS by default, TLS 1.2+, AEAD suites; HSTS when an uploaded certificate redirects plain requests | Avoid HTTP-only mode outside a trusted network |
| Denial of service | Log flood exhausting memory or disk | Bounded queues drop-and-count instead of blocking; TCP/TLS capped at 2000 connections and 200 per source; overlong lines skipped and counted; disk alerts at 20% free, oldest day removed below 5% with a critical alert | Size the disk for retention; rate-limit at the network edge |
| Denial of service | Large or slow HTTP requests | Request body capped at 1 MB and rejected with 413; a 10-second read-header timeout | — |
| Elevation of privilege | Viewer or operator performing admin actions | Role check on every route, enforced by a test of the full route/role matrix; the last admin cannot be removed | — |
| Elevation of privilege | Malicious log text executing in the console | All log text escaped before rendering; CSP forbids inline script | — |
| Elevation of privilege | Supply-chain tampering with a release | Actions pinned by commit SHA; signed `SHA256SUMS` (Sigstore keyless) and SLSA provenance; SBOM per platform; govulncheck in the gate | Verify downloads as SECURITY.md describes; protect `main` with a ruleset |

## Out of scope

- An attacker with root on the Logbell host.
- High availability: one instance is a single point of failure; monitor it from outside with `/healthz`.
- Confidentiality of plain Syslog on the wire (the protocol has none; use TLS).

## Review

Revisit this file when an entry point, a stored credential or a role is added. The dcasset address added after v2.2.11 adds no entry point: Logbell never contacts dcasset, and the address is admin-only and audited.
