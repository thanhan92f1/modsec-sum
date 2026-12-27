// Package cli implements the modsec-sum command line.
package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/thanhan92f1/modsec-sum/internal/auditlog"
	"github.com/thanhan92f1/modsec-sum/internal/report"
)

const usageText = `modsec-sum summarises ModSecurity v2 / libmodsecurity v3 audit logs.

Usage:
  modsec-sum [command] [flags] [file|dir|-]...

Inputs are serial audit logs, concurrent-mode directory trees or JSON audit
logs, optionally gzip-compressed. With no input (or "-") stdin is read.

Commands:
  summary      totals plus top rules, client IPs, URIs and hosts (default)
  rules        top rules with hits, distinct IPs and distinct URIs
  ips          top client IPs
  uris         top URIs for each of the top rules
  hosts        transactions per Host header
  timeline     transactions, blocks and rule hits per time bucket
  fp           false-positive candidates (heuristic)
  exclusions   draft CRS rule exclusions for review
  version      print the version

Run "modsec-sum <command> -h" for the flags of a command.
`

type options struct {
	format      string
	top         int
	perRule     int
	wide        bool
	allRules    bool
	anonymize   bool
	quiet       bool
	since       string
	until       string
	hosts       listFlag
	rules       listFlag
	ips         listFlag
	maxRecordMB int
	bucket      string
	minIPs      int
	minHits     int
	uri         string
	idStart     int
	global      bool
	fromFP      bool
}

type command struct {
	name  string
	help  string
	flags func(fs *flag.FlagSet, o *options)
}

var commands = []command{
	{"summary", "totals plus top rules, client IPs, URIs and hosts", nil},
	{"rules", "top rules", nil},
	{"ips", "top client IPs", nil},
	{"uris", "top URIs per rule", func(fs *flag.FlagSet, o *options) {
		fs.IntVar(&o.perRule, "per-rule", 5, "URIs listed per rule (0 = all)")
	}},
	{"hosts", "transactions per Host header", nil},
	{"timeline", "activity per time bucket", func(fs *flag.FlagSet, o *options) {
		fs.StringVar(&o.bucket, "bucket", "1h", "bucket width, e.g. 5m, 1h, 1d")
	}},
	{"fp", "false-positive candidates", fpFlags},
	{"exclusions", "draft rule exclusions", func(fs *flag.FlagSet, o *options) {
		fpFlags(fs, o)
		fs.StringVar(&o.uri, "uri", "", "only paths equal to this value (a trailing * matches a prefix)")
		fs.IntVar(&o.idStart, "id-start", 10000, "first rule ID for generated SecRule directives")
		fs.BoolVar(&o.global, "global", false, "emit SecRuleUpdateTargetById (applies to every URI) instead of path-scoped ctl rules")
		fs.BoolVar(&o.fromFP, "from-fp", false, "use false-positive candidates even when --rule or --uri is given")
	}},
}

func fpFlags(fs *flag.FlagSet, o *options) {
	fs.IntVar(&o.minIPs, "min-ips", 3, "minimum distinct client IPs per rule and path")
	fs.IntVar(&o.minHits, "min-hits", 3, "minimum matches per rule and path")
}

type env struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	now            func() time.Time
	version        string
}

// Run executes the command line and returns the process exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer, version string) int {
	return run(args, &env{stdin: stdin, stdout: stdout, stderr: stderr, now: time.Now, version: version})
}

func run(args []string, e *env) int {
	name := "summary"
	if len(args) > 0 {
		switch args[0] {
		case "-h", "-help", "--help", "help":
			fmt.Fprint(e.stdout, usageText)
			return 0
		case "-version", "--version", "version":
			fmt.Fprintf(e.stdout, "modsec-sum %s\n", e.version)
			return 0
		}
		if findCommand(args[0]) != nil {
			name, args = args[0], args[1:]
		}
	}
	cmd := findCommand(name)
	o := &options{}
	fs := flag.NewFlagSet("modsec-sum "+name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Usage: modsec-sum %s [flags] [file|dir|-]...\n\n%s.\n\nFlags:\n", name, cmd.help)
		fs.PrintDefaults()
	}
	fs.StringVar(&o.format, "format", "text", "output format: text, json or csv")
	fs.IntVar(&o.top, "top", 10, "rows per table (0 = all)")
	fs.BoolVar(&o.wide, "wide", false, "do not shorten long cells in text output")
	fs.BoolVar(&o.allRules, "all-rules", false, "include CRS anomaly scoring rules (949xxx, 959xxx, 980xxx)")
	fs.BoolVar(&o.anonymize, "anonymize", false, "truncate client IPs to /24 (IPv4) and /48 (IPv6)")
	fs.BoolVar(&o.quiet, "quiet", false, "do not print parser warnings")
	fs.StringVar(&o.since, "since", "", "only transactions at or after this time (RFC 3339, YYYY-MM-DD or a duration like 24h)")
	fs.StringVar(&o.until, "until", "", "only transactions before this time")
	fs.Var(&o.hosts, "host", "only these Host headers (repeatable, comma-separated, *.example.com for subdomains)")
	fs.Var(&o.rules, "rule", "only these rule IDs (repeatable; 942100, 942000-942999 or 942*)")
	fs.Var(&o.ips, "ip", "only these client IPs or CIDR prefixes (repeatable)")
	fs.IntVar(&o.maxRecordMB, "max-record-mb", 32, "largest JSON record or native transaction kept, in MiB")
	if cmd.flags != nil {
		cmd.flags(fs, o)
	}
	inputs, err := parseInterleaved(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if err := validate(o); err != nil {
		fmt.Fprintf(e.stderr, "modsec-sum: %v\n", err)
		return 2
	}
	code, err := execute(name, o, inputs, e)
	if err != nil {
		fmt.Fprintf(e.stderr, "modsec-sum: %v\n", err)
	}
	return code
}

func findCommand(name string) *command {
	for i := range commands {
		if commands[i].name == name {
			return &commands[i]
		}
	}
	return nil
}

// parseInterleaved lets flags follow positional arguments.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		if consumed := len(args) - len(rest); consumed > 0 && args[consumed-1] == "--" {
			return append(pos, rest...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

func validate(o *options) error {
	switch o.format {
	case "text", "json", "csv":
	default:
		return fmt.Errorf("unknown --format %q (want text, json or csv)", o.format)
	}
	if o.top < 0 || o.perRule < 0 || o.minIPs < 0 || o.minHits < 0 {
		return errors.New("numeric limits must not be negative")
	}
	if o.maxRecordMB <= 0 || o.maxRecordMB > 4096 {
		return errors.New("--max-record-mb must be between 1 and 4096")
	}
	if o.idStart < 1 {
		o.idStart = 10000
	}
	return nil
}

func execute(name string, o *options, inputs []string, e *env) (int, error) {
	flt, err := newFilter(o, e.now())
	if err != nil {
		return 2, err
	}
	var bucket time.Duration
	if name == "timeline" {
		if bucket, err = parseDuration(o.bucket); err != nil || bucket < time.Second {
			return 2, fmt.Errorf("--bucket: invalid width %q", o.bucket)
		}
	}
	cfg := report.Config{Bucket: bucket, IncludeScoring: o.allRules}
	if len(flt.rules) > 0 {
		cfg.RuleFilter = flt.ruleMatch
	}
	agg := report.New(cfg)
	handler := func(tx *auditlog.Transaction) error {
		if !flt.match(tx) {
			return nil
		}
		if o.anonymize {
			tx.ClientIP = auditlog.AnonymizeIP(tx.ClientIP)
		}
		agg.Add(tx)
		return nil
	}

	if len(inputs) == 0 {
		if f, ok := e.stdin.(*os.File); ok {
			if info, err := f.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
				return 2, errors.New("no input: give audit log files or directories, or pipe a log to stdin")
			}
		}
		inputs = []string{"-"}
	}
	opt := auditlog.Options{MaxRecordBytes: o.maxRecordMB << 20}
	var stats auditlog.Stats
	failed := false
	for _, in := range inputs {
		st, err := auditlog.ParsePath(in, e.stdin, opt, handler)
		stats.Merge(st)
		if err != nil {
			failed = true
			fmt.Fprintf(e.stderr, "modsec-sum: %v\n", err)
		}
	}
	if !o.quiet {
		for _, w := range stats.Warnings {
			fmt.Fprintf(e.stderr, "warning: %s\n", w)
		}
		if stats.MoreWarnings > 0 {
			fmt.Fprintf(e.stderr, "warning: %d more warnings not shown\n", stats.MoreWarnings)
		}
	}

	if err := render(name, o, agg, stats, e.stdout); err != nil {
		return 1, err
	}
	if failed {
		return 1, nil
	}
	return 0, nil
}

func itoa(n int) string { return strconv.Itoa(n) }

func pct(part, total int) string {
	if total == 0 {
		return "0%"
	}
	return strconv.FormatFloat(float64(part)*100/float64(total), 'f', 1, 64) + "%"
}

func render(name string, o *options, agg *report.Aggregate, stats auditlog.Stats, w io.Writer) error {
	text := o.format == "text"
	cut := func(s string, n int) string {
		if !text || o.wide {
			return s
		}
		return report.Truncate(s, n)
	}
	var tables []report.Table
	var data any
	switch name {
	case "summary":
		s := agg.Summary()
		rules, ips, paths, hosts := agg.TopRules(o.top), agg.TopIPs(o.top), agg.TopPaths(o.top), agg.TopHosts(o.top)
		tables = append(tables, summaryTable(s, stats), rulesTable(rules, cut), ipsTable(ips), pathsTable(paths, cut), hostsTable(hosts, cut))
		data = map[string]any{"summary": s, "input": stats, "top_rules": rules, "top_client_ips": ips, "top_uris": paths, "top_hosts": hosts}
	case "rules":
		rows := agg.TopRules(o.top)
		tables = append(tables, rulesTable(rows, cut))
		data = rows
	case "ips":
		rows := agg.TopIPs(o.top)
		tables = append(tables, ipsTable(rows))
		data = rows
	case "hosts":
		rows := agg.TopHosts(o.top)
		tables = append(tables, hostsTable(rows, cut))
		data = rows
	case "uris":
		rows := agg.URIsPerRule(o.top, o.perRule)
		t := report.Table{Title: "Top URIs per rule", Columns: []string{"rule", "path", "hits", "transactions", "distinct_ips", "targets", "msg"}}
		for _, r := range rows {
			for _, u := range r.URIs {
				var targets []string
				for _, tc := range u.Targets {
					targets = append(targets, tc.Target)
				}
				t.Rows = append(t.Rows, []string{r.ID, cut(u.Path, 50), itoa(u.Hits), itoa(u.Transactions), itoa(u.DistinctIPs), cut(strings.Join(targets, " "), 40), cut(r.Msg, 50)})
			}
		}
		tables = append(tables, t)
		data = rows
	case "timeline":
		rows := agg.Timeline()
		tables = append(tables, timelineTable(rows, text))
		data = rows
	case "fp":
		rows := agg.FalsePositiveCandidates(report.FPConfig{MinIPs: o.minIPs, MinHits: o.minHits}, o.top)
		t := report.Table{Title: "False-positive candidates (heuristic: review before excluding anything)",
			Columns: []string{"score", "rule", "path", "hits", "ips", "lone", "targets", "reasons", "msg"}}
		for _, c := range rows {
			var targets []string
			for _, tc := range c.Targets {
				targets = append(targets, tc.Target)
			}
			t.Rows = append(t.Rows, []string{
				strconv.FormatFloat(c.Score, 'f', 2, 64), c.RuleID, cut(c.Path, 40), itoa(c.Hits), itoa(c.DistinctIPs),
				pct(int(c.LoneRatio*100+0.5), 100), cut(strings.Join(targets, " "), 40), cut(strings.Join(c.Reasons, "; "), 70), cut(c.Msg, 40),
			})
		}
		tables = append(tables, t)
		data = rows
	case "exclusions":
		return renderExclusions(o, agg, w)
	}
	switch o.format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(data)
	case "csv":
		return report.WriteCSV(w, tables)
	default:
		return report.WriteText(w, tables)
	}
}

func renderExclusions(o *options, agg *report.Aggregate, w io.Writer) error {
	var items []report.ExclusionItem
	if (len(o.rules) > 0 || o.uri != "") && !o.fromFP {
		match := func(string) bool { return true }
		if o.uri != "" {
			if prefix, ok := strings.CutSuffix(o.uri, "*"); ok {
				match = func(p string) bool { return strings.HasPrefix(p, prefix) }
			} else {
				match = func(p string) bool { return p == o.uri }
			}
		}
		items = agg.ExclusionItems(1, match)
	} else {
		items = report.ItemsFromCandidates(agg.FalsePositiveCandidates(report.FPConfig{MinIPs: o.minIPs, MinHits: o.minHits}, o.top))
	}
	cfg := report.ExclusionConfig{IDStart: o.idStart, Global: o.global}
	switch o.format {
	case "json":
		var b strings.Builder
		if err := report.WriteExclusions(&b, items, cfg); err != nil {
			return err
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"draft": true, "items": items, "config": b.String()})
	case "csv":
		t := report.Table{Columns: []string{"rule", "path", "targets", "hits", "distinct_ips", "msg"}}
		for _, it := range items {
			t.Rows = append(t.Rows, []string{it.RuleID, it.Path, strings.Join(it.Targets, " "), itoa(it.Hits), itoa(it.DistinctIPs), it.Msg})
		}
		return report.WriteCSV(w, []report.Table{t})
	default:
		return report.WriteExclusions(w, items, cfg)
	}
}

func summaryTable(s report.Summary, st auditlog.Stats) report.Table {
	t := report.Table{Title: "Summary", Columns: []string{"metric", "value"}}
	add := func(k, v string) { t.Rows = append(t.Rows, []string{k, v}) }
	add("files read", itoa(st.Files))
	add("records skipped", itoa(st.Skipped))
	add("transactions", itoa(s.Transactions))
	add("blocked", itoa(s.Blocked)+" ("+pct(s.Blocked, s.Transactions)+")")
	add("detected, not blocked", itoa(s.DetectionOnly)+" ("+pct(s.DetectionOnly, s.Transactions)+")")
	add("no rule matches", itoa(s.NoRuleMatches))
	if s.Partial > 0 {
		add("partial records", itoa(s.Partial))
	}
	add("rule hits", itoa(s.RuleHits))
	add("distinct rules", itoa(s.DistinctRules))
	add("distinct client IPs", itoa(s.DistinctIPs))
	add("distinct hosts", itoa(s.DistinctHosts))
	if s.First != nil {
		add("first", s.First.Format(time.RFC3339))
		add("last", s.Last.Format(time.RFC3339))
	}
	return t
}

func rulesTable(rows []report.RuleRow, cut func(string, int) string) report.Table {
	t := report.Table{Title: "Top rules", Columns: []string{"rule", "hits", "tx", "blocked", "ips", "uris", "severity", "top_uri", "msg"}}
	for _, r := range rows {
		t.Rows = append(t.Rows, []string{r.ID, itoa(r.Hits), itoa(r.Transactions), itoa(r.Blocked), itoa(r.DistinctIPs), itoa(r.DistinctURIs), r.Severity, cut(r.TopURI, 40), cut(r.Msg, 60)})
	}
	return t
}

func ipsTable(rows []report.IPRow) report.Table {
	t := report.Table{Title: "Top client IPs", Columns: []string{"client_ip", "tx", "blocked", "rule_hits", "rules", "top_rule"}}
	for _, r := range rows {
		t.Rows = append(t.Rows, []string{r.IP, itoa(r.Transactions), itoa(r.Blocked), itoa(r.RuleHits), itoa(r.DistinctRules), r.TopRule})
	}
	return t
}

func pathsTable(rows []report.PathRow, cut func(string, int) string) report.Table {
	t := report.Table{Title: "Top URIs", Columns: []string{"path", "tx", "blocked", "rule_hits"}}
	for _, r := range rows {
		t.Rows = append(t.Rows, []string{cut(r.Path, 60), itoa(r.Transactions), itoa(r.Blocked), itoa(r.RuleHits)})
	}
	return t
}

func hostsTable(rows []report.HostRow, cut func(string, int) string) report.Table {
	t := report.Table{Title: "Hosts", Columns: []string{"host", "tx", "blocked"}}
	for _, r := range rows {
		t.Rows = append(t.Rows, []string{cut(r.Host, 50), itoa(r.Transactions), itoa(r.Blocked)})
	}
	return t
}

func timelineTable(rows []report.Bucket, text bool) report.Table {
	cols := []string{"start", "tx", "blocked", "detected", "rule_hits"}
	if text {
		cols = append(cols, "")
	}
	t := report.Table{Title: "Timeline (UTC)", Columns: cols}
	peak := 0
	for _, b := range rows {
		peak = max(peak, b.Transactions)
	}
	for _, b := range rows {
		row := []string{b.Start.Format(time.RFC3339), itoa(b.Transactions), itoa(b.Blocked), itoa(b.DetectionOnly), itoa(b.RuleHits)}
		if text {
			bar := ""
			if peak > 0 {
				bar = strings.Repeat("#", (b.Transactions*40+peak-1)/peak)
			}
			row = append(row, bar)
		}
		t.Rows = append(t.Rows, row)
	}
	return t
}
