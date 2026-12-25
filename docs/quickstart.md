# Quickstart

Get switch logs into Logbell and alerts firing when something goes wrong, within ten minutes. Every step says how to confirm it worked.

## 0. What you need

- A machine your switches can reach (Linux, Windows, or macOS) that can hold one file; no database to install.
- Switches that can be configured with a Syslog server address (almost every model supports this).
- A browser.

## 1. Download and start

Download the file for your platform from [Releases](https://github.com/githubflyideas/logbell/releases) and verify it with `SHA256SUMS`:

```bash
sha256sum -c SHA256SUMS --ignore-missing     # Linux
```

Then run it directly, with no arguments:

```bash
./logbell                                     # On Windows, logbell.exe
```

**On Linux, 514 is a privileged port**, and a regular user cannot bind it; the error message suggests the options. Pick one of three:

```bash
sudo setcap cap_net_bind_service=+ep ./logbell    # Recommended
sudo ./logbell                                    # Run as root
./logbell -syslog :5514                           # Use a high port; write 5514 on the switches too
```

**Confirm**: these lines in the startup log mean it worked (addresses and password will be yours):

```
Created initial administrator admin, temporary password: … (shown once; it must be changed at first sign-in)
Syslog TLS receiver started: …:6514 (certificate SHA-256 fingerprint …)
Syslog receiver started: udp/tcp …:514 (4 parsing goroutines)
Logbell … started: console https://…:8080, syslog receiver …:514 (UDP and TCP), data directory …
```

**Write down the temporary password; it will not be shown again.** If you forget it, there is a way back — see "FAQ" at the end.

## 2. Log in

Open `https://server-IP:8080` in a browser. The certificate is an automatically generated self-signed certificate, so the browser will warn it is untrusted; choose "Advanced → Continue". To remove the warning: download the certificate under "System → Console HTTPS" in the console and import it into the system trust store, or upload your own real certificate, or enter a public domain name for an automatic Let's Encrypt certificate (requires external 80/443 forwarded to the console port); you can also turn HTTPS off there (HTTP only, not recommended). Changes take effect immediately on the same port, with no restart. Log in with `admin` and the temporary password; the system will require you to change the password immediately.

## 3. Have the switches send logs here

Point the switches' Syslog server at the machine running Logbell (`10.0.0.5` is used as the example below). **Commands vary by vendor, model, and system version; follow the device documentation.** Common forms:

**Cisco IOS / IOS-XE**

```
logging host 10.0.0.5
logging trap informational
logging source-interface Loopback0        ! Optional: fixes the source address so the device name stays stable
service timestamps log datetime msec
```

**Huawei VRP**

```
info-center enable
info-center loghost 10.0.0.5
```

**H3C Comware**

```
info-center enable
info-center loghost 10.0.0.5
```

**Linux server (rsyslog)**: add a line `*.* @10.0.0.5:514` to `/etc/rsyslog.d/logbell.conf` (one `@` is UDP, two `@@` is TCP), then `systemctl restart rsyslog`.

**Confirm**: back in the console under "Monitor → Live", you should see this device's logs scrolling within a few seconds.

No device handy and want to try it first? Send one line manually from any machine:

```bash
echo '<189>Dec  9 12:00:00 sw1 %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to down' > /dev/udp/10.0.0.5/514   # bash
```

If you see no logs, check in this order:

1. Open the console "Live" page and see whether logs appear. **Not appearing** means the logs never arrived — check the network from the switch to this machine, whether the server firewall allows UDP/TCP 514, and whether you used `-syslog :5514` while the device sends to 514.
2. **The count grew but the page shows nothing**: check the drop count beside the log stream and `/healthz`.
3. Logs arrive but many are "unrecognised": the format was not recognised. Receiving is unaffected, but those logs will not trigger event-based rules; "System → Archive" shows unrecognised logs counted by source, with recent raw text.

## 4. See alerts

29 rules are enabled by default. Seven of them are for every vendor: device restart, port down, BGP and OSPF / IS-IS neighbor loss, loop, power / fan / temperature, emergency severity. The others are for critical faults of one vendor, such as a vPC peer-link or an HA failover, and stay quiet on other devices. Unplug a cable connected to a device, or use the manually sent `changed state to down` above, and the alert appears in the console. **By default, alerts are shown only in the console.**

## 5. Push to DingTalk / Feishu / WeCom

Under "Monitor → Notifications", create a channel (DingTalk, Feishu, WeCom, generic Webhook, email), enter the robot URL (if DingTalk signing is enabled, enter the secret too), and **send a test message** to confirm the group received it before continuing. Email comes in two forms: **local mail command** (mailutils / mailx installed locally and able to send) and **direct SMTP** (enter server:port, encryption mode, sender, account and password; no local dependency; STARTTLS by default, and if the server does not support it, it errors directly rather than falling back to plaintext). Recipients accept plain email addresses only (the local mail channel also accepts a local username); forms like `|command` and `/path` are always rejected. Channel send failures are retried automatically (permanent failures such as a bad URL or rejected credentials are not retried), and a channel that stays broken is reported through other channels.

Alerts of the same device and rule are collected for 15 seconds and sent as one message; the times are set at the top of the page.

**Delivery log**, below the channels, answers "what was in that message" and "did everyone get it":

- One line for each notification: time, device, rule, how many alerts it contains, and a mark for each channel. What is still being collected is listed with the seconds left. Click a line to see every alert in it with its log, and the message as it was sent.
- Search for a port or any text of a log to find the message it was in; the menus filter by device, rule, channel and result. "Show" next to a channel lists what went to it.
- A channel that did not get a message shows the reason. Correct the channel, then click "Send again" on the message: only the channels that lack it get it.

## 6. Write your own rules (try first)

Under "Monitor → Log rules", click **New rule**. One window asks four things: what to look for, which devices, how to notify, and the name (it is filled in for you).

- **What to look for**: click a common fault, or type. The search finds faults in the language you use, and any text can be used as "logs that contain …" (upper and lower case do not matter). Not sure what the log looks like? "Pick a recent log" shows what arrived lately; click one, then click the words that matter. You can also paste a log line, or click "Create rule from this log" on any log of the live page.
- **Severity, count and silence** are filled in from the built-in rule for that fault. Change them only if you want to.
- **At the bottom** the window says in one sentence what the rule will do and how many alerts it would have raised in the last 24 hours. It also tells you when another rule reports the same already, when there would be too many alerts (with a button that limits them), and when no notification channel is switched on.

"Advanced settings…" opens the full editor with everything you chose: field conditions, regular expressions, proportions, missing logs, shadow mode and backtests over 1 hour / 24 hours / 7 days. **Bring a rule for something important live like this:**

1. **Backtest**: see how many lines it matches and how many times it triggers over the last days. If the numbers look absurd, fix it first.
2. **Shadow mode**: enable shadow first; it evaluates and records alerts as usual but sends no notifications. Observe for a few days and confirm it is quiet and accurate.
3. **Go live**: once it looks right, promote it to a live rule.

The rules page flags rules that have never matched or trigger too often; check it periodically.


## 7. Handle alerts

- **Acknowledge (ack)**: operator role and above can acknowledge alerts; by default only that alert is acknowledged and later firings still notify. Pick a silence duration (e.g. 10 minutes) when acknowledging to hold repeat notifications for that long.
- **Incidents**: "Monitor → Incidents" shows what is broken now and since when. Everything one rule reports about the same thing is one incident; it ends by itself when the device logs that the port or neighbor is back. One that nothing can end closes after 24 hours without another alert, or after 7 days if the log about the recovery never came. To be told about the end as well, tick "Also notify when it is over" in the rule.
- **Maintenance windows**: for planned cutovers and upgrades, create a maintenance window (by rule and/or device); during it, alerts are recorded as usual and marked suppressed but do not notify, and normal operation resumes automatically at expiry.

## 8. Watch switch ports over SNMP (optional)

Under "Monitor → SNMP probe", enter the switch's IP and its community (or SNMPv3 credentials under "Advanced") and choose "Add device & discover ports". Tick the ports to watch and choose "Save all changes". A single port can be saved in its own row. Logbell then alerts when a port goes down, and when its traffic jumps or drops against its own average. "Monitor → Port traffic" shows the ports being watched; there a port can also be paused without losing its settings.

How often a port is read is its **interval**, 60 seconds unless changed:

- For a whole device it is set on the "SNMP probe" page. On "Port traffic", click the interval of a port to give it another one, or tick several ports and use "Batch edit": for example 10 seconds for an uplink and 5 minutes for access ports.
- When something looks wrong, that port is read every 10 seconds until it is certain, so with the default settings a port that is down is reported after 10 to 70 seconds. This can be switched off for a device ("Recheck trouble every 10 s").
- A device that does not answer has "No SNMP data" on "Port traffic"; the label at the top right opens the list of such devices, with the reason and the time of the next attempt. It raises no alert, unless "Alert when the device does not answer" is switched on for it on the "SNMP probe" page, for example for a core switch. It is asked again after 10 seconds and then less and less often, down to every 5 minutes; saving the device tries at once.

**Confirm**: the ports show their status at once and their rates within half a minute on the "Port traffic" page.

## 9. Run it long-term

**Linux (systemd)**: create a user and data directory, then write a service file `/etc/systemd/system/logbell.service`:

```ini
[Unit]
Description=Logbell
After=network.target

[Service]
User=logbell
WorkingDirectory=/var/lib/logbell
ExecStart=/usr/local/bin/logbell -data /var/lib/logbell
AmbientCapabilities=CAP_NET_BIND_SERVICE
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
sudo useradd --system --home /var/lib/logbell --create-home logbell
sudo install -m 755 logbell /usr/local/bin/logbell
sudo systemctl daemon-reload && sudo systemctl enable --now logbell
journalctl -u logbell | grep 'temporary password'          # The first-startup temporary password is here
```

`AmbientCapabilities` lets it bind 514 without root. On Windows, use Task Scheduler or a service wrapper tool so it starts at boot.

**Firewall**: allow 514 (UDP+TCP) and 6514 (TCP) only from your device network segments. **Syslog UDP/TCP has no authentication and no encryption**; any host that can connect can write logs and trigger alerts. Where devices support it, prefer TLS on 6514 (copy the certificate fingerprint from "System → Receive" and verify it matches on the device before trusting it). Allow console port 8080 only from the administrator segment.

**Monitor Logbell itself**: `/healthz` (200 when normal, 503 when unavailable) and `/readyz` need no login.

## 10. Backup, upgrade, move

- **Backup**: one click under "System → Backup" downloads all configuration and accounts (not the `hosts/` raw archive or `logs/`; copy those separately). Restoring a backup on another machine also requires the original `secret.key`, or the credentials in it cannot be decrypted. Backups contain credentials; keep them safe. Logs are in `logs/` in the data directory (one file per week, in year/month directories; to back up logs, copy only the weeks you need), and alerts and settings are in `logbell.db`.
- **Upgrade**: back up in the web UI first, stop the old version, swap in the new binary, leave the data directory alone, and start again. If you used `setcap` for port 514, run it again: the permission belongs to the file that was replaced.
- **Move**: copy the whole data directory, and **you must include `secret.key`** — passwords in the configuration are encrypted with it, and without it they cannot be decrypted.
- **Retention**: the raw archive (`data-directory/hosts/`) is not deleted automatically; only when free disk falls below 5% is the oldest day deleted, with a critical alert. The database (the range searchable in the web UI) is kept 90 days by default, adjustable with `-retention`, where 0 means no cleanup. The Cybersecurity Law requires network logs to be retained for no less than six months, and the archive satisfies this; estimate disk needs from the usage shown under "System → Archive".
- **Search older logs**: `zgrep keyword data-directory/hosts/10.0.0.1/2026-06-01.log.gz`; to verify the archive is unmodified, run `sha256sum -c SHA256SUMS` in the `hosts` directory.

## FAQ

**Cannot bind 514, or "port in use"**: on Linux, see step 1. It may also be the system's own rsyslog occupying 514: Logbell will say so directly; turn off rsyslog's remote receiving by commenting out the `imudp` and `imtcp` lines in `/etc/rsyslog.conf` and restarting rsyslog. To keep both, change ports with `-syslog :5514`. Windows usually has no privileged-port restriction, but the first listen pops up a firewall prompt; allow it.

**Forgot the administrator password**: stop Logbell, delete `users.json` in the data directory (only accounts are deleted; configuration and logs remain), and start it again; it recreates the initial administrator (`admin`, or the `-user` name if set) as on first startup and prints a new temporary password.

**Browser warns the certificate is untrusted**: normal for a self-signed certificate. To remove it, download the certificate under "System → Console HTTPS" in the console and import it into the system trust store, or upload your own certificate / use an automatic Let's Encrypt certificate.

**Alerts are too noisy**: first use the health flags on the rules page to find rules that trigger too often; use maintenance windows for known planned changes; if a rule itself is too broad, tighten its conditions, or switch it back to shadow mode while tuning.

**Want to know how many logs it can handle**: measure at your real rate on your host before deciding retention days and disk. When it cannot keep up, lines are still archived and the ones missing from the search are counted, on the page and in `/healthz`.

## Not yet verified

Vendor log format recognition rate, behaviour on real switches, and long-term running on Windows have only test data and have not run in a real data centre. Before going live, trial it with one or two devices and feed back the samples from "Unrecognised logs".
