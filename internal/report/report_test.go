package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thanhan92f1/modsec-sum/internal/auditlog"
)

var base = time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

func rule(id, target string) auditlog.RuleMatch {
	return auditlog.RuleMatch{ID: id, Msg: "msg " + id, Severity: "CRITICAL", Target: target}
}

// fixture builds a small, hand-computed data set:
//   - 8 clients post a comment with a quote: 942110 on ARGS:comment at
//     /blog/comment, alone, never blocked (a classic false positive);
//   - 1 attacker sends 3 SQLi requests to 3 paths, each tripping 942100 and
//     942190 plus the 949110 blocking rule;
//   - 1 clean transaction.
func fixture() []*auditlog.Transaction {
	var txs []*auditlog.Transaction
	for i := 0; i < 8; i++ {
		txs = append(txs, &auditlog.Transaction{
			Time:     base.Add(time.Duration(i) * time.Minute),
			ClientIP: fmt.Sprintf("203.0.113.%d", 10+i),
			Host:     "www.example.com",
			Method:   "POST",
			URI:      "/blog/comment?id=7",
			Status:   200,
			Rules:    []auditlog.RuleMatch{rule("942110", "ARGS:comment")},
		})
	}
	for i, p := range []string{"/a", "/b", "/c"} {
		txs = append(txs, &auditlog.Transaction{
			Time:        base.Add(2*time.Hour + time.Duration(i)*time.Second),
			ClientIP:    "198.51.100.66",
			Host:        "shop.example.com",
			Method:      "GET",
			URI:         p + "?q=1' or 1=1",
			Status:      403,
			Interrupted: true,
			Rules: []auditlog.RuleMatch{
				rule("942100", "ARGS:q"), rule("942190", "ARGS:q"), rule("949110", ""),
			},
		})
	}
	txs = append(txs, &auditlog.Transaction{Time: base.Add(3 * time.Hour), ClientIP: "203.0.113.99", Host: "www.example.com", URI: "/", Status: 200})
	return txs
}

func build(cfg Config) *Aggregate {
	a := New(cfg)
	for _, tx := range fixture() {
		a.Add(tx)
	}
	return a
}

func TestSummary(t *testing.T) {
	s := build(Config{}).Summary()
	if s.Transactions != 12 || s.Blocked != 3 || s.DetectionOnly != 8 || s.NoRuleMatches != 1 {
		t.Errorf("counts = %+v", s)
	}
	if s.RuleHits != 14 || s.DistinctIPs != 10 || s.DistinctRules != 3 || s.DistinctHosts != 2 {
		t.Errorf("distinct = %+v", s)
	}
	if !s.First.Equal(base) || !s.Last.Equal(base.Add(3*time.Hour)) {
		t.Errorf("range = %v..%v", s.First, s.Last)
	}
}

func TestTopRules(t *testing.T) {
	rows := build(Config{}).TopRules(0)
	if len(rows) != 3 {
		t.Fatalf("rows = %+v", rows)
	}
	r := rows[0]
	if r.ID != "942110" || r.Hits != 8 || r.DistinctIPs != 8 || r.DistinctURIs != 1 || r.TopURI != "/blog/comment" || r.TopTarg != "ARGS:comment" || r.Blocked != 0 {
		t.Errorf("first = %+v", r)
	}
	if rows[1].ID != "942100" || rows[1].DistinctIPs != 1 || rows[1].DistinctURIs != 3 || rows[1].Blocked != 3 {
		t.Errorf("second = %+v", rows[1])
	}

	with := build(Config{IncludeScoring: true}).TopRules(0)
	if len(with) != 4 {
		t.Errorf("scoring rules not included: %+v", with)
	}
	only := build(Config{RuleFilter: func(id string) bool { return id == "942190" }}).TopRules(0)
	if len(only) != 1 || only[0].ID != "942190" {
		t.Errorf("rule filter: %+v", only)
	}
	if got := build(Config{}).TopRules(1); len(got) != 1 {
		t.Errorf("limit: %d rows", len(got))
	}
}

func TestTopIPsPathsHosts(t *testing.T) {
	a := build(Config{})
	ips := a.TopIPs(2)
	if ips[0].IP != "198.51.100.66" || ips[0].RuleHits != 6 || ips[0].Blocked != 3 || ips[0].DistinctRules != 2 || ips[0].TopRule != "942100" {
		t.Errorf("ips = %+v", ips)
	}
	paths := a.TopPaths(1)
	if paths[0].Path != "/blog/comment" || paths[0].Transactions != 8 || paths[0].RuleHits != 8 {
		t.Errorf("paths = %+v", paths)
	}
	hosts := a.TopHosts(0)
	if len(hosts) != 2 || hosts[0].Host != "www.example.com" || hosts[0].Transactions != 9 || hosts[1].Blocked != 3 {
		t.Errorf("hosts = %+v", hosts)
	}
}

func TestURIsPerRule(t *testing.T) {
	got := build(Config{}).URIsPerRule(2, 2)
	if len(got) != 2 || got[1].ID != "942100" || len(got[1].URIs) != 2 || got[1].URIs[0].Path != "/a" {
		t.Fatalf("got %+v", got)
	}
	if u := got[0].URIs[0]; u.Path != "/blog/comment" || u.DistinctIPs != 8 || len(u.Targets) != 1 || u.Targets[0].Hits != 8 {
		t.Errorf("uri = %+v", u)
	}
}

func TestTimeline(t *testing.T) {
	tl := build(Config{Bucket: time.Hour}).Timeline()
	if len(tl) != 4 {
		t.Fatalf("buckets = %+v", tl)
	}
	if tl[0].Transactions != 8 || tl[0].DetectionOnly != 8 || tl[1].Transactions != 0 || tl[2].Blocked != 3 || tl[3].Transactions != 1 {
		t.Errorf("timeline = %+v", tl)
	}
	if !tl[1].Start.Equal(base.Add(time.Hour)) {
		t.Errorf("gap bucket start = %v", tl[1].Start)
	}
	if New(Config{}).Timeline() != nil {
		t.Error("timeline without bucket should be nil")
	}
}

func TestFalsePositiveCandidates(t *testing.T) {
	a := build(Config{})
	c := a.FalsePositiveCandidates(FPConfig{MinIPs: 3, MinHits: 3}, 0)
	if len(c) != 1 {
		t.Fatalf("candidates = %+v", c)
	}
	got := c[0]
	if got.RuleID != "942110" || got.Path != "/blog/comment" || got.DistinctIPs != 8 || got.LoneRatio != 1 || got.Share != 1 {
		t.Errorf("candidate = %+v", got)
	}
	// log2(9) * 1 * 1
	if got.Score != 3.17 {
		t.Errorf("score = %v", got.Score)
	}
	if len(got.Reasons) != 3 || !strings.Contains(got.Reasons[2], "ARGS:comment") {
		t.Errorf("reasons = %q", got.Reasons)
	}
	// With a low threshold the attacker's single-IP combos qualify but rank
	// below the false positive.
	all := a.FalsePositiveCandidates(FPConfig{MinIPs: 1}, 0)
	if len(all) != 7 || all[0].RuleID != "942110" {
		t.Fatalf("all = %+v", all)
	}
	if all[1].LoneRatio != 0 || all[1].Score >= all[0].Score {
		t.Errorf("attack combo ranked too high: %+v", all[1])
	}
}

func TestExclusionsScoped(t *testing.T) {
	a := build(Config{})
	items := ItemsFromCandidates(a.FalsePositiveCandidates(FPConfig{MinIPs: 3}, 0))
	var buf bytes.Buffer
	if err := WriteExclusions(&buf, items, ExclusionConfig{IDStart: 10000}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"DRAFT",
		"# /blog/comment\n",
		"#   942110 msg 942110: 8 hits from 8 client IPs\n",
		"SecRule REQUEST_FILENAME \"@streq /blog/comment\" \\\n    \"id:10000,\\\n    phase:1,\\\n    pass,\\\n    t:none,\\\n    nolog,\\\n    ctl:ruleRemoveTargetById=942110;ARGS:comment\"\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestExclusionsEdgeCases(t *testing.T) {
	items := []ExclusionItem{
		{RuleID: "920350", Path: "/health", Hits: 4, DistinctIPs: 2},
		{RuleID: "942100", Path: "/x", Targets: []string{"ARGS:a", "ARGS:b c", "REQUEST_URI"}, Hits: 2, DistinctIPs: 1},
		{RuleID: "942100", Path: "/bad\"path\nSecRuleEngine Off", Targets: []string{"ARGS:a"}},
		{RuleID: "942100", Msg: "line\nbreak", Path: "/y", Targets: []string{"ARGS:a"}, Hits: 1},
	}
	sortItems(items)
	var buf bytes.Buffer
	if err := WriteExclusions(&buf, items, ExclusionConfig{IDStart: 500}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "SecRuleEngine") {
			t.Fatalf("path injected a directive:\n%s", out)
		}
	}
	for _, want := range []string{
		"# SecRule REQUEST_FILENAME \"@streq /health\" \"id:500,phase:1,pass,t:none,nolog,ctl:ruleRemoveById=920350\"",
		"skipped: the path contains characters",
		"not converted, review by hand: 942100 on ARGS:b c",
		"not converted, review by hand: 942100 on REQUEST_URI",
		"ctl:ruleRemoveTargetById=942100;ARGS:a\"",
		"#   942100 line break: 1 hits",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}

	buf.Reset()
	if err := WriteExclusions(&buf, items, ExclusionConfig{Global: true}); err != nil {
		t.Fatal(err)
	}
	out = buf.String()
	if strings.Count(out, "SecRuleUpdateTargetById 942100 \"!ARGS:a\"") != 1 {
		t.Errorf("global output should merge paths:\n%s", out)
	}
	if !strings.Contains(out, "920350 at /health (no matched variable found)") {
		t.Errorf("missing manual note:\n%s", out)
	}

	buf.Reset()
	if err := WriteExclusions(&buf, nil, ExclusionConfig{}); err != nil || !strings.Contains(buf.String(), "Nothing to exclude") {
		t.Errorf("empty output: %v\n%s", err, buf.String())
	}
}

func TestExclusionItemsFilter(t *testing.T) {
	a := build(Config{})
	items := a.ExclusionItems(1, func(p string) bool { return p == "/a" })
	if len(items) != 2 || items[0].RuleID != "942100" || items[1].RuleID != "942190" || items[0].Targets[0] != "ARGS:q" {
		t.Errorf("items = %+v", items)
	}
	if got := a.ExclusionItems(5, nil); len(got) != 1 {
		t.Errorf("minHits: %+v", got)
	}
}

func TestWriters(t *testing.T) {
	tables := []Table{
		{Title: "One", Columns: []string{"name", "count"}, Rows: [][]string{{"alpha", "5"}, {"=cmd()", "12"}, {"esc\x1b[31m", "1"}}},
		{Title: "Two", Columns: []string{"k"}, Rows: nil},
	}
	var buf bytes.Buffer
	if err := WriteText(&buf, tables); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	if !strings.Contains(text, "  alpha         5\n") || !strings.Contains(text, "(none)") || strings.Contains(text, "\x1b") {
		t.Errorf("text:\n%q", text)
	}

	buf.Reset()
	if err := WriteCSV(&buf, tables); err != nil {
		t.Fatal(err)
	}
	// Tables have different widths, so the field count varies.
	r := csv.NewReader(strings.NewReader(buf.String()))
	r.FieldsPerRecord = -1
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if recs[0][0] != "section" || recs[2][1] != "'=cmd()" || recs[4][0] != "section" {
		t.Errorf("csv = %q", recs)
	}

	buf.Reset()
	if err := WriteCSV(&buf, tables[:1]); err != nil || !strings.HasPrefix(buf.String(), "name,count\n") {
		t.Errorf("single csv = %q (%v)", buf.String(), err)
	}
	if Truncate("abcdefgh", 5) != "ab..." || Truncate("abc", 5) != "abc" || Truncate("abcdef", 2) != "ab" {
		t.Error("Truncate")
	}
}

func TestCounterCap(t *testing.T) {
	c := newCounter(2)
	for _, k := range []string{"a", "b", "c", "a"} {
		c.add(k, 1)
	}
	if c.distinct() != 2 || !c.truncated() || c.m["a"] != 2 {
		t.Errorf("counter = %+v", c)
	}
	a := New(Config{MaxDistinct: 2})
	for _, tx := range fixture() {
		a.Add(tx)
	}
	if n := len(a.ips); n != 3 { // two real IPs plus "(other)"
		t.Errorf("ips tracked = %d", n)
	}
}
