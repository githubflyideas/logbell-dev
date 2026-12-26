# Changelog

All notable changes to Logbell are recorded here, in English only.
The format follows Keep a Changelog; versions follow semantic
versioning.

## [Unreleased]

## [3.9.0] - 2026-12-26

### Changed

- Live page: what one rule says about one device is one row, so that 20
  ports of one switch no longer push the other devices out of sight. The
  row says how often, opens to every time with its port and log line, and
  one "Ack" answers all of it.
- Live page, log stream: a device that keeps saying the same is one row,
  the newest line with how often, which opens to the earlier ones. Lines
  that differ in numbers, addresses or port names only count as the same.
  "Fold repeats" switches this off.
- New rule: the window opens with the latest logs, one of each kind.
  Click one, then the words that matter; each becomes a condition that
  can be taken out again. The common faults are one click away. Devices,
  level, how often and the name are folded under "More settings", filled
  in as before, and the line above "Save" says what the rule will do.
- New rule: how serious it is, is chosen right there, without opening the
  settings. In a log that was clicked, the device and the type of log can
  be clicked like every word.
- Log rules: the list can be narrowed to one level. Ticked rules, or all
  of them, are switched on or off or given another level together. The
  "Enabled" column is a switch.

### Fixed

- A device whose logs name no host was called by its address with a "|"
  after it, in board faults, restarts and their notifications.
- Release binaries no longer report themselves as "modified": the release
  workflow wrote files into the source tree before it built them.

## [3.8.1] - 2026-12-26

### Fixed

- Live log streaming now stops promptly when a session ends, and
  signing out closes the stream in the browser first.

## [3.8.0] - 2026-12-26

### Fixed

- Creating a rule from a log on the Live page no longer replaces all
  alert rules with the new one when the rules page had not been opened
  yet. Rules, notification channels and SNMP devices are now changed on
  top of what the server has, so two administrators cannot undo each
  other's work. Before the update, open the rules page once before you
  create a rule from a log. Rules that were lost can be put back with
  one click under "Common rules".
- The raw archive no longer loses lines around midnight and when a disk
  write fails: a daily file is compressed only once it is complete, and
  the original is removed only after the compressed copy was verified.
- SNMP probe: an unticked port is no longer monitored after saving. Up
  to 3.7.2 unticking a port had no effect, and "Delete selected ports"
  deleted the ports that were ticked to be monitored.
- SNMP probe: the switch that turns a device on or off is visible, and
  the reason for a refused save is shown in the editor.
- SNMP probe: after a device restarts, ports are followed by name when
  their numbers changed; a counter that was reset is no longer reported
  as traffic; the alerts of a port that is paused or removed end.
- A settings backup contains the SNMP devices with their ports and
  limits, and restoring it brings them back. Backups made up to 3.7.2 do
  not have them and leave the devices alone when restored.
- History search returns the same results on every page and in every
  weekly database file.
- A source that is silent is noticed however many sources there are.
- The live stream stops as soon as the login ends.
- The console says when it cannot reach the server instead of showing
  old numbers, and loads what it missed after reconnecting.
- The description of a rule is shown in the chosen language, and says
  whether the rule also notifies when it is over.
- The fields of the change-password form and of the rule editor are
  named for screen readers.
- Creating a rule: searching for a fault finds it by its name in the
  shown language, not only in English; words typed into it match in
  upper and lower case; "Advanced settings" keeps what was entered; the
  words of a log are no longer translated; and "only this device" uses
  the address of the source when the log has no device name.
- A confirmation that is asked while a window is open is shown on top of
  it instead of behind it.
- Read-only accounts no longer see buttons for rules that would be
  refused.
- A message that was waiting for its next attempt when Logbell stopped
  is sent after the restart instead of being lost.
- A channel that refuses messages for good is reported as such, and not
  as having "failed 4 times in a row" after a single attempt.
- A digest counts every log line once. A port that went down ten times
  was reported with "55 hits", because the counts of overlapping windows
  were added up.
- History: the "No channel" mark is shown in the chosen language.
- The first start no longer says that a temporary password is above when
  the password was given with `-password` or `LOGBELL_PASSWORD`.
- Any number of browser tabs can be open. Over plain HTTP the seventh
  never loaded, because every tab kept a connection for the live stream
  and browsers allow six to one server. Only a tab that shows the Live
  page now has one; coming back to it loads what arrived meanwhile.
- The Live page says when logs could not be saved, for example because
  the disk is full, and what is wrong. It said "none dropped". The parts
  of Logbell that have a fault are named in the shown language, and the
  link leads to the page that shows more.
- An archive write failure no longer counts as a fault of the present
  until the next restart, only for ten minutes. The number of failures
  stays on the Archive page.
- Maintenance windows: devices whose logs come through a relay can be
  chosen. The list knew one device for each source address.
- The console asks for more contrast when the system does so in dark
  themes, too. It used the grey of the light themes there, which could
  hardly be read. The frame of the cards is back; surplus braces in the
  style sheet had disabled it and a few other rules.
- In Arabic and Urdu a date is no longer shown back to front.
- Some texts were shown in English or with the wrong words in other
  languages: "Repeat" for the new password, "OK" for a state, starts and
  stops of the service in the audit log and the faults of rules.

### Added

- Delivery log on the notification channels page: every notification with
  the time, the device, the rule, the number of alerts folded into it
  and the result for each channel. A line opens to all of its alerts
  with their logs and to the text that was sent. It can be searched by
  any alert in it and filtered by device, rule, channel and result.
  Notifications that are still being collected are listed with the
  seconds left. It starts with this version and is kept as long as the
  logs are.
- Delivery log: a notification that did not reach a channel can be sent
  again to that channel alone, or to all that lack it; a message in
  several parts continues with the first missing one. Channels that have
  it already do not get it twice.
- Port traffic: every port has its own interval, from 10 seconds to an
  hour, for one port or for several at once; a port without one follows
  its device as before. The page shows the interval of each port and when
  it was last read.
- SNMP probe: when something looks wrong, the port is read every 10
  seconds until that is certain, and again until it is over. With the
  default settings a port that is down is reported after 10 to 70 seconds
  instead of up to two minutes. It can be switched off for a device, and
  is off for devices whose confirm count was raised above two before the
  update, because they were meant to be slow.
- `GET /api/v1/notify/log`, `/notify/log/{id}`, `/notify/log/alerts` and
  `POST /api/v1/notify/resend`.
- New rule: one window instead of a three-step wizard and a separate
  one for rules from a log. Click a fault, type words, paste a line or
  pick a recent log and click the words that matter; severity, count and
  silence are filled in from the built-in rule for that fault. The
  window says in one sentence what the rule will do and how many alerts
  it would have raised in the last 24 hours, and points out a rule that
  reports the same already, too many alerts (with a button that limits
  them) and that no notification channel is switched on.
- `POST /api/v1/rules/preview` returns those numbers and hints. It is
  not recorded in the audit log, because it changes nothing and is asked
  after every change; the same now goes for `rules/summary`.
- Rule conditions can look at the whole log line (field `raw`), which
  includes the program name and the `%MODULE-3-NAME` part.
- Incidents page: everything one rule reports about the same thing is one
  incident, shown on a timeline with its duration, with acknowledge,
  close and a link to the logs around it.
- An incident ends by itself when the device logs that the port,
  neighbor or other fault is over. A rule can also notify about that
  ("Also notify when it is over"); new installations do so for BGP and
  OSPF / IS-IS neighbors. An incident that nothing can end closes after
  24 hours without another alert, and one whose recovery was never
  logged after 7 days. This includes those left open by 3.7.
- SNMP port alerts are also recorded as logs of the device (module
  `SNMP`), in the live stream, in the history and in the filter by
  device. They do not count as a sign of life of a silent log source.
- `GET /api/v1/incidents` takes `since`. `PUT` of rules, channels and
  SNMP devices accepts `If-Match` and answers 412 when the list was
  changed since it was read. The rule summary also returns its `parts`.

### Changed

- Logs are handled about twice as fast: on four cores a single sender
  gets more than 20000 lines a second onto the disk instead of 9000, at
  half the processor time for each line. Rules that search for text are
  first checked for a word that every match must contain.
- The colours of all themes were adjusted so that every text is readable
  on every row and label.
- All lists of the console look alike: rows alternate between light and
  tinted, on the computer and on the phone.
- On a phone the header takes one row, alerts come first on the Live
  page, and a rule, an account or a log takes a few lines instead of
  half a screen. What is only needed to manage a list is left out there.
- Rules: the condition names a fault with its description instead of the
  search pattern behind it, which is shown when the pointer rests on it.
  "Never matched" is no longer red; it is not a fault.
- Audit log: the details of a long request are folded instead of filling
  the page.
- SNMP probe: a device that does not answer raises an alert only when
  that is switched on for it ("Alert when the device does not answer").
  It is off for all devices, also after an update, because an outage of
  the network between Logbell and the switches raised one alert for each
  of them; those that are open at the update are closed.
- Port traffic: a port that cannot be read says "No SNMP data" instead of
  showing its last values. The red list above the table is gone; the line
  of the device names the reason and the next attempt, and a small label
  at the top narrows the list to such devices.
- Port traffic: the ports stand below their device, in rows that
  alternate between light and tinted, with the status as a coloured
  label. On a phone the page only shows the ports and their rates;
  settings, and the SNMP probe page, are for a larger screen.
- SNMP probe editor: the device has a panel of its own with its settings
  in groups, and the limits of a port are in a second line below it, so
  that the table fits the page and Save and Delete stay close to the
  port. Changed rows are highlighted.
- SNMP probe: a port whose status the device itself calls unknown is no
  longer reported as down.
- SNMP probe: a device that does not answer is asked again after 10
  seconds; after about 30 seconds the attempts become less frequent, down
  to every 5 minutes, and take two small requests each. Any number of
  devices that are down no longer delays the others. The page says when
  the next attempt is, and saving the device tries at once.
- SNMP probe: polls are spread over time instead of all starting in the
  same second, and ports with different intervals share requests. A
  change to one device no longer polls all the others.
- SNMP probe: a counter that stands still is taken for "no traffic" only
  after 30 seconds. Many devices bring their counters up to date only
  every 10 to 30 seconds, and read faster than that they seemed to stop
  and to surge in turns.
- SNMP alerts say how long the problem was observed, such as "70s",
  instead of the interval times the count.
- SNMP probe editor: a ticked port is monitored. A changed port has its
  own Save and Undo in its row (Enter saves it too), the device settings
  have theirs, and "Save all changes" does everything at once. Saving
  stays on the page, at the same row; leaving with changes asks first.
  Only what was changed is sent, so changes made elsewhere stay.
- SNMP probe editor: an unticked port keeps its settings. A single port,
  or all that are not monitored, can be deleted; that is asked about and
  done at once. The traffic of the ports is refreshed while editing.
- Port traffic: "Edit" changes one port in a dialog on the same page
  instead of opening the editor of the whole device.
- The notification channels page shows whether messages are delivered,
  and the last error.
- Static files are compressed and revalidated, and the log source list
  and archive statistics no longer read the whole data set.

## [3.7.2] - 2026-12-25

### Fixed

- The live log rule filter now matches the recorded rule name exactly,
  including when a text search falls back to the recorded rule matches.
  Wildcards and partial names no longer return unrelated logs, and a
  rule filter is no longer dropped on that fallback path.
- Incident summary counts no longer ignore database read errors.
- The top navigation stays centered on wide screens.

## [3.7.0] - 2026-12-24

### Added

- Alert digest: alerts from the same device and rule are collected
  for 15 seconds and sent as one summary notification; during a
  continuing storm a digest goes out every 60 seconds. Targets are
  listed in full (paged), pending digests survive a restart, and a
  persistence failure sends immediately instead of holding the alert.
  The digest can be switched off and retimed on the notification
  channels page.
- Incidents view of grouped alerts with acknowledge and resolve,
  covered by the permission matrix and OpenAPI.

## [3.6.0] - 2026-12-24

### Changed

- The product name is now written Logbell everywhere.
- Change password and the version moved into System overview; the
  password form is inline instead of a dialog, and the top bar no
  longer carries the version.
- The monitored ports page is now called Port traffic.
- Alert rules are sorted with enabled rules first by default.
- The file watcher section says plainly that it reads files rsyslog
  already writes and does not start rsyslog.

### Added

- The live log filter can filter by alert rule, sharing the rule list
  with the maintenance window form (`rule` parameter on
  `GET /api/v1/logs`).

### Fixed

- Creating a maintenance window works when the server clock is ahead
  of the browser: the console sends a duration and the server
  computes the end time (`duration_minutes` on `POST /api/v1/mutes`).

## [3.5.2] - 2026-12-24

### Changed

- Five colour themes (light, gray, slate, navy, black), the same set
  as vyos-sflow, picked with dots in System overview and kept per
  browser. The version in the top bar is plain single colour again.

## [3.5.1] - 2026-12-24

### Fixed

- Discovering an unreachable device fails in about three seconds with
  a short message instead of appearing to hang for twelve.
- The "Configuration changed or saved" seed rule renames from its
  legacy Chinese name on upgrade like the other seeds.
- Last poll never shows a future time when the server clock is ahead.
- The version digits use saturated multi-colour styling.

### Added

- The SNMP device list has an enable/disable switch per device.

## [3.5.0] - 2026-12-24

### Fixed

- "Show undescribed" is now a switch and actually filters: a port
  whose description is empty, a dash, or just its own name counts as
  undescribed, so devices that echo the port name into the alias no
  longer defeat the filter.
- Saving selected ports enables the device. A discovered device could
  stay disabled while its ports were saved as monitored, so the
  Monitored ports page showed "Device disabled" and no traffic values
  even though discovery worked.
- Legacy Chinese seed rule names rename to the English seed name on
  upgrade even when the rule was retuned or still matches by the old
  regex instead of an event; rule names in the console follow the
  interface language.

### Changed

- The logo is larger with the LogBell name to its right, and the
  version in the top bar uses multi-colour digits.

## [3.4.1] - 2026-12-24

### Added

- Monitored ports can be paused and resumed, per row or in batch, on
  the Monitored ports page. A paused port keeps its settings but is not
  polled and does not alert; its status shows Paused instead of stale
  rates. When every monitored port of a device is paused, no SNMP is
  sent to it and no device-unreachable alert fires. Resuming starts
  from a fresh counter baseline, so the first sample only seeds the
  baseline and traffic during the pause cannot false-alert.

### Fixed

- Acknowledged alerts no longer reappear as unacknowledged: a recovery
  ends an ack's silence window without deleting the ack, a
  re-acknowledgement cannot move an ack's coverage backward and
  resurrect newer cards of the same group, ack identity ignores stray
  whitespace in rule/key, and the console drops stale refresh replies
  that could bring acknowledged cards back. Two groups acknowledged
  one after the other both stay acknowledged, and a single old alert
  stays acknowledged across refreshes, repeat firings and recovery.

## [3.4.0] - 2026-12-24

### Fixed

- Acknowledging an alert now clears every unacknowledged card of the
  same group up to the clicked card, in the console and the batch API;
  acknowledged groups no longer reappear after a refresh. New alerts
  after the acknowledgement still notify; no default silence.
- Vendor knowledge-base entries corrected (Arista, Huawei, Juniper,
  Ruijie, HPE, MikroTik, Palo Alto), event mapping kept, Lenovo XCC
  code recognition tightened to the official FQXS format.
- SNMP device list: duplicate device/address columns merged, the save
  button only appears while editing ports, and last-poll times are
  serialized in UTC so the console shows browser local time.
- Console: subtitle removed, larger two-line logo, version at the top
  right of the account, fixed navigation width, sub-navigation wraps
  instead of cutting off, SNMP add row labelled Device IP / Community
  with the add button on the right, port table spacing, Tag renamed to
  Note in all languages with hover hints for Note and Floor, and the
  show-undescribed switch always visible in the toolbar.

## [3.3.2] - 2026-12-24

### Fixed

- Mixed-language console text: rule names seeded by Chinese-era
  versions are renamed to the English seed name on load (only when the
  rule is otherwise untouched), so they follow the console language
  instead of staying Chinese in every language. History keeps the old
  name; user-renamed or retuned rules are left alone.
- Vendor template names, descriptions and tuning notes, event hints,
  channel group and field labels, audit actions and system alert names
  now have translations in all 16 console languages.
- Linux knowledge-base notes are in English like the other vendors.

## [3.3.1] - 2026-12-24

### Fixed

- Vendor template mnemonics corrected against official documents
  after a second verification pass: Huawei LCCP/ROUTETHRESHOLDEXCEED/
  DAI_DROP_PACKET/HRP core state, Juniper VCCPD_PROTOCOL_ADJDOWN/
  JSRPD_RG_STATE_CHANGE/BGP_PREFIX_THRESH_EXCEEDED, Arista
  CAPACITY utilization/PROCESS_TERMINATED/BGP notification, Ruijie
  RLDP link-detect-error/NFPP_ARP_GUARD, HPE VSF vsfd, Cisco vPC and
  EtherChannel branches. The unverifiable Arista CoPP template was
  removed.

## [3.3.0] - 2026-12-24

### Added

- Vendor knowledge base for Cisco, Huawei, Juniper, Arista, FortiGate,
  Palo Alto, F5, BMC, HPE Aruba, MikroTik, and Ruijie: about 680
  curated messages with sources, benign negative samples, and event
  mapping, on top of the H3C and Linux data.
- 22 verified high-frequency vendor faults are enabled on fresh
  installs with no cooldown (vPC/MLAG/M-LAG split, UDLD, storm
  control, BGP prefix limits, stack member loss, HA failover,
  IPsec tunnel down, virtual server unavailable, uncorrectable
  ECC, drive fault, VSX peer down, and similar). Existing installs
  are unaffected. Every other vendor rule stays a manual template;
  noisy rules such as blocked-threat alerts are never default-on.
- The knowledge base works at runtime: fired alerts and rule
  suggestions carry the matched vendor note and official doc link,
  and `GET /api/v1/kb` plus `GET /api/v1/kb/explain` search and
  explain log lines. FortiGate, Palo Alto, F5, MikroTik, HPE, and
  Dell BMC log formats are now recognized natively.
- Each default rule has positive and negative regression samples;
  vendor coverage cases cover every vendor template.

### Removed

- Unverifiable synthetic vendor data (A10, Hillstone, ZTE, Sangfor,
  DPtech, Renzixing) and fabricated or mismatched messages found
  during official-document verification.

## [3.2.0] - 2026-12-24

### Removed

- Port threshold match mode (any/all), the per-device description
  filter, drop-and-down-only, and the uplink preset. Ports are picked
  by hand, so alerting no longer depends on port descriptions.

### Added

- Port picker search by port name or description, a description
  column, and a show-undescribed toggle; described ports show by
  default. Search only helps picking; nothing is stored as a rule.
- Monitored ports alert on link down (after the confirm count) and
  on recovery.

## [3.1.0] - 2026-12-24

### Added

- Port traffic thresholds gain a match mode: any threshold (ratio or
  absolute, the default) or all thresholds (every enabled ratio and
  absolute threshold must hit). A device-wide default can be set, and
  each port inherits it or overrides it explicitly.
- Port alerting can be limited by port description per device: all
  ports (the default), only ports with a description, or only ports
  whose description contains one of a comma-separated keyword list.
  Ports outside the filter never alert. A drop-and-down-only option
  suppresses traffic surge alerts, and an opt-in uplink preset on the
  monitored ports page sets the keyword filter (uplink, core, trunk)
  plus drop-and-down-only in one click; nothing is pre-selected.
- Monitored ports now alert on link down (after the confirm count)
  and on recovery, subject to the description filter.

### Fixed

- SNMPv3 authentication is placed by offset in the packet.
- A data race in log queries across shards is fixed.

## [3.0.0] - 2026-12-23

### Changed

- Code, comments, built-in rule names, errors, logs and notifications are in English. Server messages are shown in English in every console language.
- The console is written in English and offered in 17 languages: English, Chinese, Spanish, French, Portuguese, German, Russian, Japanese, Korean, Indonesian, Vietnamese, Arabic, Hindi, Bengali, Urdu, Turkish and Thai. Arabic and Urdu are laid out right to left.
- Log recognition expects devices to log in English. Recognition of Chinese keywords is removed, as is Sangfor-specific parsing.

### Removed

- Upgrade support for data directories written before 3.0.0: the migration code and the old fields it read. Start 3.0.0 with an empty data directory.

### Fixed

- The account name in the header is no longer cut off on wide screens.
- Operator-typed group field names are escaped in the rules table.
- An invalid backup file shows a translated message instead of the browser's JSON error.
- A long option no longer widens the system page on phones.
- Lists typed with full-width punctuation are still split into separate values.
