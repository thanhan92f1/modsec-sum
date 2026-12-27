package cli

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/thanhan92f1/modsec-sum/internal/auditlog"
)

// listFlag is a repeatable, comma-separated string flag.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

type ruleSpec struct {
	exact  string
	prefix string
	lo, hi int
	isRng  bool
}

func parseRuleSpec(s string) (ruleSpec, error) {
	if lo, hi, ok := strings.Cut(s, "-"); ok {
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || a > b {
			return ruleSpec{}, fmt.Errorf("invalid rule range %q", s)
		}
		return ruleSpec{lo: a, hi: b, isRng: true}, nil
	}
	if p, ok := strings.CutSuffix(s, "*"); ok {
		return ruleSpec{prefix: p}, nil
	}
	return ruleSpec{exact: s}, nil
}

func (r ruleSpec) match(id string) bool {
	switch {
	case r.isRng:
		n, err := strconv.Atoi(id)
		return err == nil && n >= r.lo && n <= r.hi
	case r.exact != "":
		return id == r.exact
	default:
		return strings.HasPrefix(id, r.prefix)
	}
}

type filter struct {
	since, until time.Time
	hosts        []string
	rules        []ruleSpec
	ips          []netip.Prefix
}

func newFilter(o *options, now time.Time) (*filter, error) {
	f := &filter{}
	var err error
	if o.since != "" {
		if f.since, err = parseTime(o.since, now); err != nil {
			return nil, fmt.Errorf("--since: %w", err)
		}
	}
	if o.until != "" {
		if f.until, err = parseTime(o.until, now); err != nil {
			return nil, fmt.Errorf("--until: %w", err)
		}
	}
	for _, h := range o.hosts {
		f.hosts = append(f.hosts, strings.ToLower(h))
	}
	for _, r := range o.rules {
		spec, err := parseRuleSpec(r)
		if err != nil {
			return nil, fmt.Errorf("--rule: %w", err)
		}
		f.rules = append(f.rules, spec)
	}
	for _, s := range o.ips {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, fmt.Errorf("--ip: %q is neither an address nor a CIDR prefix", s)
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		f.ips = append(f.ips, p.Masked())
	}
	return f, nil
}

func (f *filter) ruleMatch(id string) bool {
	if len(f.rules) == 0 {
		return true
	}
	for _, r := range f.rules {
		if r.match(id) {
			return true
		}
	}
	return false
}

func (f *filter) hostMatch(host string) bool {
	if len(f.hosts) == 0 {
		return true
	}
	host = strings.ToLower(host)
	for _, h := range f.hosts {
		if suffix, ok := strings.CutPrefix(h, "*."); ok {
			if strings.HasSuffix(host, "."+suffix) {
				return true
			}
		} else if host == h {
			return true
		}
	}
	return false
}

func (f *filter) ipMatch(ip string) bool {
	if len(f.ips) == 0 {
		return true
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap().WithZone("")
	for _, p := range f.ips {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (f *filter) match(tx *auditlog.Transaction) bool {
	if !f.since.IsZero() || !f.until.IsZero() {
		if tx.Time.IsZero() {
			return false
		}
		if !f.since.IsZero() && tx.Time.Before(f.since) {
			return false
		}
		if !f.until.IsZero() && !tx.Time.Before(f.until) {
			return false
		}
	}
	if !f.hostMatch(tx.Host) || !f.ipMatch(tx.ClientIP) {
		return false
	}
	if len(f.rules) > 0 {
		for _, r := range tx.Rules {
			if f.ruleMatch(r.ID) {
				return true
			}
		}
		return false
	}
	return true
}

// parseDuration accepts Go durations plus a "d" (day) suffix.
func parseDuration(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}

// parseTime accepts RFC 3339, "2006-01-02[ 15:04[:05]]" (UTC) or a
// duration meaning "that long before now".
func parseTime(s string, now time.Time) (time.Time, error) {
	if d, err := parseDuration(s); err == nil {
		return now.Add(-d), nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("cannot parse time %q (use RFC 3339, YYYY-MM-DD[ HH:MM] or a duration such as 24h or 7d)", s)
}
