# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- Streaming parser for ModSecurity v2 and libmodsecurity v3 audit logs: native
  serial format, concurrent-mode directory trees and JSON (both shapes),
  gzip-compressed or plain, from files or stdin, with bounded line and record
  sizes.
- Extraction of time, client IP, Host, method, URI, status, interruption,
  detection-only mode, CRS anomaly scores and per-rule id, msg, severity, tags,
  data, file, line and matched variable.
- Commands `summary`, `rules`, `ips`, `uris`, `hosts`, `timeline`, `fp` and
  `exclusions`, with text, JSON and CSV output.
- Filters `--since`, `--until`, `--host`, `--rule` (ids, ranges, prefixes) and
  `--ip` (addresses and CIDR prefixes); `--anonymize` truncates client IPs to
  /24 and /48.
- False-positive candidate heuristic and draft CRS exclusions
  (`ctl:ruleRemoveTargetById` scoped by `REQUEST_FILENAME`, or
  `SecRuleUpdateTargetById` with `--global`).

[Unreleased]: https://github.com/thanhan92f1/modsec-sum/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/modsec-sum/releases/tag/v0.1.0
