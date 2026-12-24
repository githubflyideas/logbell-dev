# 0001. One static binary, all state in one data directory

Status: Accepted (from v1.0)

## Context

Logbell targets small network teams who replace a hand-run rsyslog box. They have no database administrator, often no internet access on the monitoring host, and need to install, back up and move the tool without help.

## Decision

Ship one statically linked binary per platform (`CGO_ENABLED=0`, pure-Go SQLite). Keep every piece of state in one data directory: configuration and accounts as small JSON files, alerts and logs in SQLite, raw lines as plain files.

## Consequences

- Install is "copy and run"; backup is "copy the directory" or the console's backup; migration is "move the directory".
- No horizontal scaling and no built-in high availability. Throughput is bounded by one machine's disk (measured around 6500 lines/s sustained on a throttled shared machine; see `docs/quality`).
- Pure-Go SQLite is slower than the C library; acceptable for the target volume.
