# Changelog

All notable changes to LogBell are recorded here, in English only.
The format follows Keep a Changelog; versions follow semantic
versioning.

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
