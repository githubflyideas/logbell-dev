# 0002. v2.0: cut to log alerting and raw archiving

Status: Accepted (v2.0.0, extended in v2.1.0 and v2.1.1)

## Context

v1.x had grown SNMP polling, traffic rules, a daily report, a correlation settings page, a dcasset integration with an API token, API tokens, `/metrics` and rule import. Each needed its own configuration and tests, and most users only used log alerting.

## Decision

Remove everything except receiving logs, alerting on them and keeping them. Old configuration for removed features is ignored and cleaned up; old database tables are left untouched; removed endpoints answer 404/405.

## Consequences

- Smaller attack surface and test surface; one clear job.
- Users who relied on a removed feature must keep v1.x or use another tool. COMPATIBILITY.md now states how future removals are announced.
- The dcasset integration later returned in a much smaller form; see [0004](0004-dcasset-link-only.md).
