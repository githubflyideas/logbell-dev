# Roadmap and product decisions

Confirmed item by item with the product owner on 2026-12-10 (benchmarked against swatch, logwatch, rsyslog).

| Question | Decision | Status |
|---|---|---|
| How far to replace rsyslog | Replace only the central collection server; keep the local rsyslog / journald | Written into the docs |
| Default retention | The raw archive is not deleted automatically, only warnings are given | Done |
| Disk nearly full | At 5% remaining, delete the oldest day (archive first; delete from the database only when there is nothing left to delete there); alert below 20% | Done |
| Raw files | Written in real time per device, like rsyslog: `hosts/<IP>/<date>.log`, compressed the next day with a SHA-256 recorded | Done |
| Database vs. files | Files are kept long-term; the database (searchable in the web UI) defaults to 90 days | Done |
| Daily report | Removed in the v2.0.0 refinement: an alerting product does not do daily reports | Removed |
| Forwarding out | Not supported for now | — |
| Rule active time windows | Not doing for now | — |
| Running a script on alert | Not doing (use a Webhook) | — |
