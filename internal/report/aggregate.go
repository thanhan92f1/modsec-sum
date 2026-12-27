// Package report aggregates parsed audit log transactions into the tables
// printed by modsec-sum: top rules, client IPs, URIs, a timeline, false
// positive candidates and draft rule exclusions.
package report

import (
	"sort"
	"strings"
	"time"

	"github.com/thanhan92f1/modsec-sum/internal/auditlog"
)

// DefaultMaxDistinct caps every distinct-value counter so that memory stays
// bounded on very large logs. Values beyond the cap are counted but not
// tracked individually, and distinct counts become lower bounds.
const DefaultMaxDistinct = 100000

// Config controls aggregation.
type Config struct {
	// Bucket is the timeline bucket width; zero disables the timeline.
	Bucket time.Duration
	// IncludeScoring keeps the CRS anomaly-scoring rules (949xxx blocking
	// evaluation, 959xxx outbound blocking, 980xxx correlation) in the
	// per-rule reports. They fire as a consequence of other rules, so they
	// are hidden by default.
	IncludeScoring bool
	// RuleFilter, when set, limits per-rule statistics to matching rule IDs.
	RuleFilter func(id string) bool
	// MaxDistinct caps distinct-value counters (DefaultMaxDistinct if 0).
	MaxDistinct int
}

// IsScoringRule reports whether id belongs to the CRS anomaly scoring and
// correlation rules.
func IsScoringRule(id string) bool {
	return len(id) == 6 && (strings.HasPrefix(id, "949") || strings.HasPrefix(id, "959") || strings.HasPrefix(id, "980"))
}

// counter counts occurrences of keys with a cap on distinct keys.
type counter struct {
	m        map[string]int
	max      int
	overflow int
}

func newCounter(limit int) *counter { return &counter{m: map[string]int{}, max: limit} }

func (c *counter) add(k string, n int) {
	if v, ok := c.m[k]; ok {
		c.m[k] = v + n
		return
	}
	if len(c.m) >= c.max {
		c.overflow += n
		return
	}
	c.m[k] = n
}

func (c *counter) distinct() int   { return len(c.m) }
func (c *counter) truncated() bool { return c.overflow > 0 }

type kv struct {
	Key   string
	Count int
}

// top returns the n most frequent keys (all when n <= 0), ties broken by key.
func (c *counter) top(n int) []kv {
	out := make([]kv, 0, len(c.m))
	for k, v := range c.m {
		out = append(out, kv{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

type ruleStats struct {
	id, msg, severity string
	hits, tx, blocked int
	ips, paths        *counter
	targets           *counter
}

type ipStats struct {
	tx, blocked, hits int
	rules             *counter
}

type pathStats struct {
	tx, blocked, hits int
}

type comboKey struct{ rule, path string }

type comboStats struct {
	hits, tx, blocked, lone int
	ips, targets, hosts     *counter
}

type bucket struct {
	tx, blocked, detected, hits int
}

// Aggregate accumulates statistics over transactions.
type Aggregate struct {
	cfg                            Config
	total, blocked, detected, hits int
	partial                        int
	first, last                    time.Time
	ips                            map[string]*ipStats
	hosts                          *counter
	hostBlocked                    *counter
	paths                          map[string]*pathStats
	rules                          map[string]*ruleStats
	combos                         map[comboKey]*comboStats
	buckets                        map[int64]*bucket
}

// New returns an empty aggregate.
func New(cfg Config) *Aggregate {
	if cfg.MaxDistinct <= 0 {
		cfg.MaxDistinct = DefaultMaxDistinct
	}
	return &Aggregate{
		cfg:         cfg,
		ips:         map[string]*ipStats{},
		hosts:       newCounter(cfg.MaxDistinct),
		hostBlocked: newCounter(cfg.MaxDistinct),
		paths:       map[string]*pathStats{},
		rules:       map[string]*ruleStats{},
		combos:      map[comboKey]*comboStats{},
		buckets:     map[int64]*bucket{},
	}
}

func (a *Aggregate) countRule(id string) bool {
	if !a.cfg.IncludeScoring && IsScoringRule(id) {
		return false
	}
	return a.cfg.RuleFilter == nil || a.cfg.RuleFilter(id)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// Add folds one transaction into the aggregate.
func (a *Aggregate) Add(tx *auditlog.Transaction) {
	a.total++
	blocked := tx.Interrupted
	detected := !blocked && len(tx.Rules) > 0
	switch {
	case blocked:
		a.blocked++
	case detected:
		a.detected++
	}
	if tx.Partial {
		a.partial++
	}
	if !tx.Time.IsZero() {
		if a.first.IsZero() || tx.Time.Before(a.first) {
			a.first = tx.Time
		}
		if tx.Time.After(a.last) {
			a.last = tx.Time
		}
	}
	ip := orDash(tx.ClientIP)
	host := orDash(tx.Host)
	path := tx.Path()

	is := a.ips[ip]
	if is == nil {
		if len(a.ips) >= a.cfg.MaxDistinct {
			is = a.ips["(other)"]
			if is == nil {
				is = &ipStats{rules: newCounter(a.cfg.MaxDistinct)}
				a.ips["(other)"] = is
			}
		} else {
			is = &ipStats{rules: newCounter(a.cfg.MaxDistinct)}
			a.ips[ip] = is
		}
	}
	is.tx++
	a.hosts.add(host, 1)
	ps := a.paths[path]
	if ps == nil && len(a.paths) < a.cfg.MaxDistinct {
		ps = &pathStats{}
		a.paths[path] = ps
	}
	if ps != nil {
		ps.tx++
	}
	if blocked {
		is.blocked++
		a.hostBlocked.add(host, 1)
		if ps != nil {
			ps.blocked++
		}
	}

	// A transaction where a single non-scoring rule fired is a hint that
	// the request was otherwise unremarkable.
	nonScoring := map[string]bool{}
	for _, r := range tx.Rules {
		if !IsScoringRule(r.ID) {
			nonScoring[r.ID] = true
		}
	}
	lone := len(nonScoring) == 1

	txHits := 0
	seen := map[string]bool{}
	for i := range tx.Rules {
		r := &tx.Rules[i]
		if !a.countRule(r.ID) {
			continue
		}
		txHits++
		rs := a.rules[r.ID]
		if rs == nil {
			rs = &ruleStats{
				id:      r.ID,
				ips:     newCounter(a.cfg.MaxDistinct),
				paths:   newCounter(a.cfg.MaxDistinct),
				targets: newCounter(a.cfg.MaxDistinct),
			}
			a.rules[r.ID] = rs
		}
		if rs.msg == "" {
			rs.msg = r.Msg
		}
		if rs.severity == "" {
			rs.severity = r.Severity
		}
		rs.hits++
		is.rules.add(r.ID, 1)
		key := comboKey{r.ID, path}
		cs := a.combos[key]
		if cs == nil && len(a.combos) < a.cfg.MaxDistinct {
			cs = &comboStats{
				ips:     newCounter(a.cfg.MaxDistinct),
				targets: newCounter(a.cfg.MaxDistinct),
				hosts:   newCounter(a.cfg.MaxDistinct),
			}
			a.combos[key] = cs
		}
		if cs != nil {
			cs.hits++
		}
		if r.Target != "" {
			rs.targets.add(r.Target, 1)
			if cs != nil {
				cs.targets.add(r.Target, 1)
			}
		}
		if seen[r.ID] {
			continue
		}
		seen[r.ID] = true
		rs.tx++
		rs.ips.add(ip, 1)
		rs.paths.add(path, 1)
		if blocked {
			rs.blocked++
		}
		if cs != nil {
			cs.tx++
			cs.ips.add(ip, 1)
			cs.hosts.add(host, 1)
			if blocked {
				cs.blocked++
			}
			if lone {
				cs.lone++
			}
		}
	}
	a.hits += txHits
	is.hits += txHits
	if ps != nil {
		ps.hits += txHits
	}

	if a.cfg.Bucket > 0 && !tx.Time.IsZero() {
		start := tx.Time.Truncate(a.cfg.Bucket).Unix()
		b := a.buckets[start]
		if b == nil {
			b = &bucket{}
			a.buckets[start] = b
		}
		b.tx++
		b.hits += txHits
		switch {
		case blocked:
			b.blocked++
		case detected:
			b.detected++
		}
	}
}
