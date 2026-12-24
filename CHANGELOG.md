# Changelog

All notable changes to LogBell are recorded here, in English only.
The format follows Keep a Changelog; versions follow semantic
versioning.

## [Unreleased]

### Added

- Port traffic thresholds gain a match mode: any threshold (ratio or
  absolute, the default) or all thresholds (every enabled ratio and
  absolute threshold must hit). A device-wide default can be set, and
  each port inherits it or overrides it explicitly.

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
