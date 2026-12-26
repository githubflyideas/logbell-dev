# Logbell

<p align="center"><img src="docs/logbell-logo.svg" alt="Logbell" width="120"></p>

**Your logs say "error." Your phone buzzes. One binary, with or without rsyslog.**

<p align="center"><img src="docs/logbell-demo-20261225-v5.gif" alt="An error log line rings the bell and buzzes a phone" width="920"></p>

Switch and server logs come in, the important lines alert you at once, and every line is archived raw, per device and per day. All setup in the web console (17 languages); no config files, no separate database.

> Status: v3.8.1, not yet accepted on real switches or a production network. [Changelog](CHANGELOG.md)

## Run

Download from [Releases](https://github.com/githubflyideas/logbell/releases), then:

```bash
sudo setcap cap_net_bind_service=+ep ./logbell   # allow port 514
./logbell
```

Open `https://localhost:8080`, log in as `admin` with the temporary password printed at startup, point your switches' Syslog here. Rules for the key faults are on by default. Full steps: [quickstart](docs/quickstart.md).

No rsyslog? Logbell receives Syslog itself (UDP/TCP 514, TLS 6514). Already have rsyslog writing to disk? It can tail those files instead. It does not replace local rsyslog/journald or forward to a SIEM.

## What it does

- **Recognise** — Cisco, Huawei, H3C, ZTE, Juniper, Fortinet and more; 47 built-in events (port down, BGP/OSPF loss, reboot, power/fan, login failure). Tick, don't write regex.
- **Alert** — event, field, regex, severity and device rules; "M times in N minutes"; a new rule takes one window that says what it will do and how often it would have fired in the last 24 hours; shadow mode first if you like. Every hit is recorded; a burst from one device arrives as one summary message. Rules can also tell you when it is over.
- **Incidents** — what is broken now and since when, on one timeline. An incident closes by itself when the device logs that the port or neighbor is back.
- **Notify** — 62 channels: DingTalk, Feishu, WeCom, Telegram, Slack, Discord, Teams, email, Webhook, PagerDuty and more. A delivery log shows every message, the alerts folded into it and the result for each channel, and sends it again to the ones that missed it.
- **SNMP probe** — optional. Add a switch by IP, tick ports, get alerted when a port goes down and on traffic spikes and drops; every port can have its own interval, from 10 seconds to an hour, and trouble is rechecked every 10 seconds; the alerts also stand among the logs of the device; pause a port any time without losing its settings. SNMPv2c and v3.
- **Store and search** — raw archive in `data/hosts/<device IP>/<date>.log`, kept long-term; 90 days searchable in the console.
- **Watches itself** — if it drops logs or disk writes fail, it alerts you through the same channels. Data loss is never hidden.

## More

[Quickstart](docs/quickstart.md) · [Languages](docs/LANGUAGES.md) · [Architecture](docs/architecture.md) · [Compatibility](COMPATIBILITY.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

Inspired by [swatchdog](https://github.com/ToddAtkins/swatchdog), the classic log watcher formerly known as swatch. It did one job, and did it well, for many years. Many of us learned log alerting from it. Thank you.

Apache-2.0.
