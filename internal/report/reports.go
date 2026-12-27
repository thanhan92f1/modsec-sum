package report

import (
	"math"
	"sort"
	"time"
)

// Summary holds totals over all transactions that passed the filters.
type Summary struct {
	Transactions  int        `json:"transactions"`
	Blocked       int        `json:"blocked"`
	DetectionOnly int        `json:"detected_not_blocked"`
	NoRuleMatches int        `json:"no_rule_matches"`
	Partial       int        `json:"partial_records,omitempty"`
	RuleHits      int        `json:"rule_hits"`
	DistinctIPs   int        `json:"distinct_client_ips"`
	DistinctRules int        `json:"distinct_rules"`
	DistinctHosts int        `json:"distinct_hosts"`
	First         *time.Time `json:"first,omitempty"`
	Last          *time.Time `json:"last,omitempty"`
}

// Summary returns the totals.
func (a *Aggregate) Summary() Summary {
	s := Summary{
		Transactions:  a.total,
		Blocked:       a.blocked,
		DetectionOnly: a.detected,
		NoRuleMatches: a.total - a.blocked - a.detected,
		Partial:       a.partial,
		RuleHits:      a.hits,
		DistinctIPs:   len(a.ips),
		DistinctRules: len(a.rules),
		DistinctHosts: a.hosts.distinct(),
	}
	if !a.first.IsZero() {
		f, l := a.first, a.last
		s.First, s.Last = &f, &l
	}
	return s
}

// RuleRow is one line of the top-rules report.
type RuleRow struct {
	ID           string `json:"id"`
	Msg          string `json:"msg"`
	Severity     string `json:"severity,omitempty"`
	Hits         int    `json:"hits"`
	Transactions int    `json:"transactions"`
	Blocked      int    `json:"blocked_transactions"`
	DistinctIPs  int    `json:"distinct_ips"`
	DistinctURIs int    `json:"distinct_uris"`
	// Capped is set when a distinct counter hit its limit, making the
	// distinct counts lower bounds.
	Capped  bool   `json:"capped,omitempty"`
	TopURI  string `json:"top_uri,omitempty"`
	TopTarg string `json:"top_target,omitempty"`
}

// TopRules returns rules ordered by hits (all when n <= 0).
func (a *Aggregate) TopRules(n int) []RuleRow {
	rows := make([]RuleRow, 0, len(a.rules))
	for _, rs := range a.rules {
		r := RuleRow{
			ID:           rs.id,
			Msg:          rs.msg,
			Severity:     rs.severity,
			Hits:         rs.hits,
			Transactions: rs.tx,
			Blocked:      rs.blocked,
			DistinctIPs:  rs.ips.distinct(),
			DistinctURIs: rs.paths.distinct(),
			Capped:       rs.ips.truncated() || rs.paths.truncated(),
		}
		if t := rs.paths.top(1); len(t) > 0 {
			r.TopURI = t[0].Key
		}
		if t := rs.targets.top(1); len(t) > 0 {
			r.TopTarg = t[0].Key
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Hits != rows[j].Hits {
			return rows[i].Hits > rows[j].Hits
		}
		return rows[i].ID < rows[j].ID
	})
	return limit(rows, n)
}

func limit[T any](rows []T, n int) []T {
	if n > 0 && len(rows) > n {
		return rows[:n]
	}
	return rows
}

// IPRow is one line of the top-client-IPs report.
type IPRow struct {
	IP            string `json:"ip"`
	Transactions  int    `json:"transactions"`
	Blocked       int    `json:"blocked"`
	RuleHits      int    `json:"rule_hits"`
	DistinctRules int    `json:"distinct_rules"`
	TopRule       string `json:"top_rule,omitempty"`
}

// TopIPs returns client IPs ordered by transactions with rule hits, then
// by transactions.
func (a *Aggregate) TopIPs(n int) []IPRow {
	rows := make([]IPRow, 0, len(a.ips))
	for ip, is := range a.ips {
		r := IPRow{IP: ip, Transactions: is.tx, Blocked: is.blocked, RuleHits: is.hits, DistinctRules: is.rules.distinct()}
		if t := is.rules.top(1); len(t) > 0 {
			r.TopRule = t[0].Key
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].RuleHits != rows[j].RuleHits {
			return rows[i].RuleHits > rows[j].RuleHits
		}
		if rows[i].Transactions != rows[j].Transactions {
			return rows[i].Transactions > rows[j].Transactions
		}
		return rows[i].IP < rows[j].IP
	})
	return limit(rows, n)
}

// PathRow is one line of the top-URIs report.
type PathRow struct {
	Path         string `json:"path"`
	Transactions int    `json:"transactions"`
	Blocked      int    `json:"blocked"`
	RuleHits     int    `json:"rule_hits"`
}

// TopPaths returns request paths ordered by rule hits, then transactions.
func (a *Aggregate) TopPaths(n int) []PathRow {
	rows := make([]PathRow, 0, len(a.paths))
	for p, ps := range a.paths {
		rows = append(rows, PathRow{Path: p, Transactions: ps.tx, Blocked: ps.blocked, RuleHits: ps.hits})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].RuleHits != rows[j].RuleHits {
			return rows[i].RuleHits > rows[j].RuleHits
		}
		if rows[i].Transactions != rows[j].Transactions {
			return rows[i].Transactions > rows[j].Transactions
		}
		return rows[i].Path < rows[j].Path
	})
	return limit(rows, n)
}

// HostRow is one line of the hosts report.
type HostRow struct {
	Host         string `json:"host"`
	Transactions int    `json:"transactions"`
	Blocked      int    `json:"blocked"`
}

// TopHosts returns Host headers ordered by transactions.
func (a *Aggregate) TopHosts(n int) []HostRow {
	var rows []HostRow
	for _, h := range a.hosts.top(n) {
		rows = append(rows, HostRow{Host: h.Key, Transactions: h.Count, Blocked: a.hostBlocked.m[h.Key]})
	}
	return rows
}

// URIHit is one path a rule matched on.
type URIHit struct {
	Path         string        `json:"path"`
	Hits         int           `json:"hits"`
	Transactions int           `json:"transactions"`
	DistinctIPs  int           `json:"distinct_ips"`
	Targets      []TargetCount `json:"targets,omitempty"`
}

// TargetCount is a matched variable and how often it matched.
type TargetCount struct {
	Target string `json:"target"`
	Hits   int    `json:"hits"`
}

// RuleURIs lists the top paths of one rule.
type RuleURIs struct {
	ID   string   `json:"id"`
	Msg  string   `json:"msg"`
	Hits int      `json:"hits"`
	URIs []URIHit `json:"uris"`
}

func targetsOf(c *counter, n int) []TargetCount {
	var out []TargetCount
	for _, t := range c.top(n) {
		out = append(out, TargetCount{Target: t.Key, Hits: t.Count})
	}
	return out
}

// URIsPerRule returns, for the top nRules rules, their top nURIs paths.
func (a *Aggregate) URIsPerRule(nRules, nURIs int) []RuleURIs {
	byRule := map[string][]URIHit{}
	for k, cs := range a.combos {
		byRule[k.rule] = append(byRule[k.rule], URIHit{
			Path:         k.path,
			Hits:         cs.hits,
			Transactions: cs.tx,
			DistinctIPs:  cs.ips.distinct(),
			Targets:      targetsOf(cs.targets, 3),
		})
	}
	var out []RuleURIs
	for _, r := range a.TopRules(nRules) {
		uris := byRule[r.ID]
		sort.Slice(uris, func(i, j int) bool {
			if uris[i].Hits != uris[j].Hits {
				return uris[i].Hits > uris[j].Hits
			}
			return uris[i].Path < uris[j].Path
		})
		out = append(out, RuleURIs{ID: r.ID, Msg: r.Msg, Hits: r.Hits, URIs: limit(uris, nURIs)})
	}
	return out
}

// Bucket is one timeline interval.
type Bucket struct {
	Start         time.Time `json:"start"`
	Transactions  int       `json:"transactions"`
	Blocked       int       `json:"blocked"`
	DetectionOnly int       `json:"detected_not_blocked"`
	RuleHits      int       `json:"rule_hits"`
}

// maxFilledBuckets bounds the number of empty buckets inserted to make the
// timeline continuous.
const maxFilledBuckets = 10000

// Timeline returns buckets in time order. Gaps are filled with empty
// buckets unless that would exceed maxFilledBuckets.
func (a *Aggregate) Timeline() []Bucket {
	if a.cfg.Bucket <= 0 || len(a.buckets) == 0 {
		return nil
	}
	keys := make([]int64, 0, len(a.buckets))
	for k := range a.buckets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	step := int64(a.cfg.Bucket / time.Second)
	fill := step > 0 && (keys[len(keys)-1]-keys[0])/step < maxFilledBuckets
	var out []Bucket
	add := func(k int64) {
		b := a.buckets[k]
		row := Bucket{Start: time.Unix(k, 0).UTC()}
		if b != nil {
			row.Transactions, row.Blocked, row.DetectionOnly, row.RuleHits = b.tx, b.blocked, b.detected, b.hits
		}
		out = append(out, row)
	}
	if fill {
		for k := keys[0]; k <= keys[len(keys)-1]; k += step {
			add(k)
		}
	} else {
		for _, k := range keys {
			add(k)
		}
	}
	return out
}

func round2(f float64) float64 { return math.Round(f*100) / 100 }
