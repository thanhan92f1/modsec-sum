# modsec-sum

`modsec-sum` reads ModSecurity audit logs and tells you which rules fire, for
whom and where. Use it to tune the
[OWASP Core Rule Set](https://coreruleset.org/) (CRS), find false positives and
spot attacks. It also drafts rule exclusions for you to review.

It is a single static binary with no runtime dependencies. It works with
ModSecurity v2 (Apache) and libmodsecurity v3 (nginx and others).

## Why

The audit log has the details you need for tuning: which rule matched, on
which variable, on which URI and from which client. But it is spread over
multi-part records that are hard to read and harder to count. The usual
question is: *"Is rule 942100 on `/blog/comment` an attack or a false
positive?"* A rule that hundreds of different clients trip on one form field
is very likely a false positive. A rule tripped by one client on fifty paths
is very likely a scan. `modsec-sum` counts these things for you.

## Install

Download a binary for Linux (amd64/arm64), macOS (amd64/arm64) or Windows
(amd64) from the [releases page](https://github.com/thanhan92f1/modsec-sum/releases)
and check it against `SHA256SUMS`:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

Or build it from source with Go 1.22 or newer:

```sh
go install github.com/thanhan92f1/modsec-sum/cmd/modsec-sum@latest
```

## Inputs

| Input | Notes |
| --- | --- |
| Serial audit log (`SecAuditLogType Serial`) | v2 boundaries `--1a2b3c4d-A--` and v3 boundaries `---ZcwRfeVO---A--` |
| Concurrent mode (`SecAuditLogType Concurrent`) | pass the storage directory; every file below it is read |
| JSON (`SecAuditLogFormat JSON`) | v2 shape (`audit_data.messages`) and v3 shape (`transaction.messages`), one object per line or pretty-printed |
| gzip | detected from the file content, not the file name |
| stdin | when no file is given, or for `-` |

Each file is checked for its format on its own, so you can mix formats in one
run. Only sections A, B, F and H are kept (B and F only up to the end of
their headers). Request and response bodies are skipped. Lines longer than
1 MiB are cut short. JSON records and transactions larger than
`--max-record-mb` (32 MiB by default) are skipped, with a warning. So memory
use depends on the number of distinct rules, IPs and URIs, not on the size of
the log.

For each transaction it extracts: time, client IP, Host, method, URI,
status, interruption, the CRS anomaly scores, and for every rule message:
id, msg, severity, tags, data, file, line and the matched variable
(`ARGS:comment`, `REQUEST_HEADERS:User-Agent`, ...).

## Usage

```
modsec-sum [command] [flags] [file|dir|-]...
```

| Command | What it shows |
| --- | --- |
| `summary` (default) | totals, top rules, top client IPs, top URIs, hosts |
| `rules` | top rules with hits, transactions, blocked, distinct IPs, distinct URIs, top URI |
| `ips` | top client IPs with blocked count, rule hits and their most frequent rule |
| `uris` | for each top rule, its top URIs and matched variables |
| `hosts` | transactions per Host header |
| `timeline` | transactions, blocked, detected and rule hits per bucket (`--bucket 5m`, `1h`, `1d`) |
| `fp` | false-positive candidates (heuristic, see below) |
| `exclusions` | draft CRS rule exclusions to review |

Flags that work with every command:

| Flag | Meaning |
| --- | --- |
| `--format text\|json\|csv` | output format (default `text`) |
| `--top N` | rows per table, `0` for all (default 10) |
| `--since`, `--until` | time window: RFC 3339, `2026-12-27`, `2026-12-27 10:00` (UTC) or a duration back from now such as `24h` or `7d` |
| `--host` | Host header; repeat it or use commas; `*.example.com` matches subdomains |
| `--rule` | rule IDs: `942100`, a range `942000-942999` or a prefix `942*` |
| `--ip` | client addresses or CIDR prefixes such as `203.0.113.0/24` |
| `--anonymize` | cut client IPs down to /24 (IPv4) or /48 (IPv6) before counting |
| `--all-rules` | also count the CRS scoring rules 949xxx, 959xxx and 980xxx, which are hidden by default because other rules trigger them |
| `--wide` | do not shorten long cells in text output |
| `--quiet` | hide parser warnings |

With `--rule`, a transaction is kept when at least one of its rules matches,
and only the selected rules are counted in the per-rule tables.

### Examples

An overview of yesterday's traffic on one site:

```sh
modsec-sum --since 24h --host www.example.com /var/log/modsec_audit.log
```

Rotated and compressed logs, plus a concurrent-mode tree:

```sh
modsec-sum rules --top 25 /var/log/modsec_audit.log.*.gz /var/log/modsec_audit/
```

Which URIs and parameters trip the SQL injection rules:

```sh
modsec-sum uris --rule 942000-942999 --per-rule 10 audit.log
```

Who is attacking you, as CSV for a spreadsheet:

```sh
modsec-sum ips --top 0 --format csv audit.log > clients.csv
```

Hourly activity from a JSON log read on stdin:

```sh
zcat audit.json.gz | modsec-sum timeline --bucket 1h
```

Machine-readable output for scripts and dashboards:

```sh
modsec-sum summary --format json --anonymize audit.log | jq '.top_rules[:5]'
```

Example `rules` output (illustrative numbers):

```
Top rules
  rule    hits  tx  blocked  ips  uris  severity  top_uri           msg
  942110   412  412       0  377     1  WARNING   /account/profile  SQL Injection Attack: Common Injection Testing Detected
  930120    38   38      38    2    17  CRITICAL  /wp-login.php     OS File Access Attempt
  913100    21   21       9    3     9  CRITICAL  /                 Found User-Agent associated with security scanner
```

Rule 942110 above is the classic pattern of a false positive: hundreds of
clients, one URI, never blocked. Rule 930120 is a scan: few clients, many
URIs, always blocked.

## False-positive candidates

`modsec-sum fp` groups matches by (rule, path) and ranks the groups by:

1. **Distinct client IPs.** Many different clients that trip the same rule on
   the same path are more likely ordinary users than attackers.
2. **Lone matches.** The share of transactions where this was the only
   non-scoring rule that matched. Real attacks usually trip several rules.
3. **Consistency.** How much of the traffic lands on one variable, such as a
   free-text form field that is allowed to contain quotes or markup.

The score is `log2(1 + IPs) * (0.5 + 0.5 * lone) * (0.5 + 0.5 * consistency)`.
`--min-ips` (default 3) and `--min-hits` (default 3) set the minimum size of
a group. The output lists the reasons for each candidate.

This is a heuristic that orders things for review. It is not a verdict. A
widespread scanner or a botnet can look exactly like many ordinary users.

## Draft exclusions

`modsec-sum exclusions` turns (rule, path, variable) combinations into
configuration snippets. **They are drafts.** Read every line before you
deploy it. An exclusion that is too broad switches off protection for that
parameter.

By default, combinations come from the false-positive candidates. Use
`--rule` and/or `--uri` (exact path, or a prefix ending in `*`) to pick them
yourself. `--from-fp` keeps the candidate list even when you pass a filter.

```sh
modsec-sum exclusions --min-ips 2 --min-hits 2 internal/auditlog/testdata/concurrent
```

```
# modsec-sum: DRAFT rule exclusions
#
# These snippets are generated from audit log statistics. They are drafts:
# review every line before use. An exclusion that is too broad switches off
# protection against real attacks on that parameter or path.
#
# Runtime exclusions scoped by REQUEST_FILENAME (the path without the query
# string). Put them BEFORE the CRS rules are included, for example in
# REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf. Rule IDs start at 10000;
# move them to a range that is free in your configuration.

# /account/profile
#   942110 SQL Injection Attack: Common Injection Testing Detected: 2 hits from 2 client IPs
SecRule REQUEST_FILENAME "@streq /account/profile" \
    "id:10000,\
    phase:1,\
    pass,\
    t:none,\
    nolog,\
    ctl:ruleRemoveTargetById=942110;ARGS:bio"
```

`--global` prints `SecRuleUpdateTargetById 942110 "!ARGS:bio"` instead. That
directive applies to every URI and goes after the CRS include. `--id-start`
sets the first rule ID. What the generator will not do:

1. If the matched variable cannot be recovered from the message, it prints a
   commented-out `ctl:ruleRemoveById` line and says so.
2. Paths and variable names that would need escaping (quotes, spaces,
   commas, semicolons) are not converted. They are listed for you to handle
   by hand.

## Limitations

1. **Log format variations.** Audit log layouts differ between ModSecurity
   versions, connectors and `SecAuditLogParts` settings. The parser was
   written against the documented formats and synthetic samples of them. If
   a section is missing (for example no B or F section), the related fields
   stay empty or fall back to the `[uri]` and `[hostname]` tags of the v3
   messages. Records it cannot parse are counted and reported as warnings.
2. **Interruptions.** v2 records the interruption in `Action: Intercepted`.
   v3 native logs record it in the "Access denied" message. The v3 JSON log
   has no such field, so a transaction counts as blocked when a CRS
   blocking-evaluation rule (949110/959100) matched and the status is 400 or
   higher. Engine mode `DetectionOnly` is read from v2 `Engine-Mode` and v3
   `secrules_engine` and is never counted as blocked.
3. **Timestamps.** libmodsecurity's JSON `time_stamp` has no time zone, so it
   is read as UTC. All times are reported in UTC.
4. **Matched variable.** It is recovered from the message text (`at
   ARGS:x.`, `` against variable `ARGS:x' ``, `found within ARGS:x:`). Some
   operators do not log it. Paths are used as logged, with no
   percent-decoding, so check how `REQUEST_FILENAME` normalises them on your
   server.
5. **Heuristics.** The false-positive score and the draft exclusions are aids
   for a human reviewer. They are not a security decision.
6. **Memory.** Each distinct-value counter is capped at 100,000 entries. Past
   that cap, distinct counts are lower bounds (`capped` in JSON output).
7. **CSV.** Cells that start with `=`, `+`, `-` or `@` get a leading `'` so
   that spreadsheets do not run them as formulas. Text output replaces
   control characters.

## Development

```sh
go test ./...
go test -run '^$' -fuzz '^FuzzParse$' -fuzztime 30s ./internal/auditlog
golangci-lint run
```

The test fixtures in `internal/auditlog/testdata` are synthetic. They use
documentation addresses (RFC 5737, RFC 3849) and `example.com` names.

## License

Apache License 2.0. See [LICENSE](LICENSE).
