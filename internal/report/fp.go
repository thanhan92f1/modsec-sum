package report

import (
	"fmt"
	"math"
	"sort"
)

// FPConfig sets the thresholds of the false-positive heuristic.
type FPConfig struct {
	// MinIPs is the minimum number of distinct client IPs that must have
	// triggered the rule on the same path.
	MinIPs int
	// MinHits is the minimum number of matches on the path.
	MinHits int
}

// Candidate is a rule and path combination that looks like a false
// positive. It is a hint for review, not a verdict.
type Candidate struct {
	RuleID       string        `json:"rule_id"`
	Msg          string        `json:"msg"`
	Path         string        `json:"path"`
	Hits         int           `json:"hits"`
	Transactions int           `json:"transactions"`
	Blocked      int           `json:"blocked_transactions"`
	DistinctIPs  int           `json:"distinct_ips"`
	Hosts        []string      `json:"hosts,omitempty"`
	Targets      []TargetCount `json:"targets,omitempty"`
	// LoneRatio is the share of transactions in which this was the only
	// (non-scoring) rule that matched.
	LoneRatio float64 `json:"lone_ratio"`
	// Share is the fraction of all of the rule's hits that fell on this path.
	Share   float64  `json:"share_of_rule_hits"`
	Score   float64  `json:"score"`
	Reasons []string `json:"reasons"`
}

// FalsePositiveCandidates ranks (rule, path) combinations by how much they
// look like a false positive:
//
//   - many distinct client IPs trigger the same rule on the same path
//     (attacks usually come from few sources and spread over many paths);
//   - the rule is often the only one that matched in the transaction
//     (real attacks tend to trip several rules);
//   - the matches concentrate on one variable (a form field that legitimately
//     contains quotes, markup or long text).
//
// The score is log2(1+IPs) * (0.5+0.5*lone) * (0.5+0.5*consistency).
func (a *Aggregate) FalsePositiveCandidates(cfg FPConfig, n int) []Candidate {
	if cfg.MinIPs <= 0 {
		cfg.MinIPs = 1
	}
	var out []Candidate
	for k, cs := range a.combos {
		if IsScoringRule(k.rule) {
			continue
		}
		ips := cs.ips.distinct()
		if ips < cfg.MinIPs || cs.hits < cfg.MinHits || cs.tx == 0 {
			continue
		}
		rs := a.rules[k.rule]
		c := Candidate{
			RuleID:       k.rule,
			Msg:          rs.msg,
			Path:         k.path,
			Hits:         cs.hits,
			Transactions: cs.tx,
			Blocked:      cs.blocked,
			DistinctIPs:  ips,
			Targets:      targetsOf(cs.targets, 5),
			LoneRatio:    round2(float64(cs.lone) / float64(cs.tx)),
		}
		for _, h := range cs.hosts.top(5) {
			c.Hosts = append(c.Hosts, h.Key)
		}
		if rs.hits > 0 {
			c.Share = round2(float64(cs.hits) / float64(rs.hits))
		}
		consistency := 0.0
		if len(c.Targets) > 0 {
			consistency = float64(c.Targets[0].Hits) / float64(cs.hits)
		}
		lone := float64(cs.lone) / float64(cs.tx)
		c.Score = round2(math.Log2(1+float64(ips)) * (0.5 + 0.5*lone) * (0.5 + 0.5*consistency))
		c.Reasons = append(c.Reasons, fmt.Sprintf("%d distinct client IPs", ips))
		if lone >= 0.5 {
			c.Reasons = append(c.Reasons, fmt.Sprintf("only rule matched in %.0f%% of transactions", lone*100))
		}
		if consistency >= 0.8 {
			c.Reasons = append(c.Reasons, fmt.Sprintf("%.0f%% of matches on %s", consistency*100, c.Targets[0].Target))
		}
		if c.Share >= 0.5 && rs.paths.distinct() > 1 {
			c.Reasons = append(c.Reasons, fmt.Sprintf("%.0f%% of this rule's hits", c.Share*100))
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].Hits != out[j].Hits {
			return out[i].Hits > out[j].Hits
		}
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		return out[i].Path < out[j].Path
	})
	return limit(out, n)
}
