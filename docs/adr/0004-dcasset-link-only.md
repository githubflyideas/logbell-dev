# 0004. dcasset integration comes back as a link only

Status: Accepted (Unreleased, after v2.2.11)

## Context

v1 looked up each source IP in dcasset through its API with a stored token, to show the device's rack and owner. v2.0.0 removed it (see [0002](0002-subtraction-to-log-alerting.md)). Operators still want to go from an alert to the device's place in the data centre in one click.

## Decision

Store one dcasset base address (`dcasset_link` in `settings.json`, admin-only, audited). The console turns IP addresses in alerts and logs into links to `<address>/search?q=<ip>`, opened in a new tab with `noopener noreferrer`. Logbell itself never calls dcasset and stores no dcasset credentials.

## Consequences

- No token to leak, no network dependency, no new failure mode: with no address set, nothing changes.
- The user's own dcasset login decides what they can see; Logbell shows no dcasset data inline.
- The address is a new field, so the frozen upgrade fixtures and their assertion that v1's `dcasset_url` is discarded stay untouched.
