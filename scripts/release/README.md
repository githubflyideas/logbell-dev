# Release acceptance

Black-box checks of one Logbell binary, through its command line, network ports and data directory:

```
node scripts/release/verify.cjs /path/to/logbell [load lines, default 50000]
```

Node 22, no dependencies. Run it on the published binary after each release.

Checked: the version is reported; a first start forces a new password; anonymous requests are refused; no line is lost from the raw archive under load; a link-down line raises an alert; everything survives a restart; a backup restores into an empty installation.

Real device logs, once there are any, belong under `scripts/release/samples/`, with addresses, host names, user names, serial numbers, community strings and passwords replaced.
