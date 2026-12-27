package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// ExclusionItem is a rule, path and set of targets to draft an exclusion for.
type ExclusionItem struct {
	RuleID      string   `json:"rule_id"`
	Msg         string   `json:"msg,omitempty"`
	Path        string   `json:"path"`
	Targets     []string `json:"targets,omitempty"`
	Hits        int      `json:"hits"`
	DistinctIPs int      `json:"distinct_ips"`
}

// ExclusionItems returns one item per (rule, path) whose path is accepted by
// match and which has at least minHits matches. Scoring rules are skipped.
func (a *Aggregate) ExclusionItems(minHits int, match func(path string) bool) []ExclusionItem {
	var out []ExclusionItem
	for k, cs := range a.combos {
		if IsScoringRule(k.rule) || cs.hits < minHits || (match != nil && !match(k.path)) {
			continue
		}
		it := ExclusionItem{RuleID: k.rule, Msg: a.rules[k.rule].msg, Path: k.path, Hits: cs.hits, DistinctIPs: cs.ips.distinct()}
		for _, t := range cs.targets.top(0) {
			it.Targets = append(it.Targets, t.Key)
		}
		out = append(out, it)
	}
	sortItems(out)
	return out
}

// ItemsFromCandidates converts false-positive candidates to exclusion items.
func ItemsFromCandidates(cands []Candidate) []ExclusionItem {
	out := make([]ExclusionItem, 0, len(cands))
	for _, c := range cands {
		it := ExclusionItem{RuleID: c.RuleID, Msg: c.Msg, Path: c.Path, Hits: c.Hits, DistinctIPs: c.DistinctIPs}
		for _, t := range c.Targets {
			it.Targets = append(it.Targets, t.Target)
		}
		out = append(out, it)
	}
	sortItems(out)
	return out
}

func sortItems(items []ExclusionItem) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Path != items[j].Path {
			return items[i].Path < items[j].Path
		}
		return items[i].RuleID < items[j].RuleID
	})
}

// ExclusionConfig controls snippet generation.
type ExclusionConfig struct {
	// IDStart is the first rule ID used for generated SecRule directives.
	IDStart int
	// Global emits SecRuleUpdateTargetById directives, which apply to every
	// URI, instead of runtime exclusions scoped by REQUEST_FILENAME.
	Global bool
}

func safePath(p string) bool {
	if p == "" || !strings.HasPrefix(p, "/") {
		return false
	}
	for _, c := range p {
		if c <= ' ' || c == 0x7f || c == '"' || c == '\\' || c == '\'' {
			return false
		}
	}
	return true
}

// safeTarget accepts COLLECTION:key targets whose characters cannot break
// the action list of a SecRule directive.
func safeTarget(t string) bool {
	coll, key, ok := strings.Cut(t, ":")
	if !ok || coll == "" || key == "" {
		return false
	}
	for _, c := range coll {
		if (c < 'A' || c > 'Z') && c != '_' {
			return false
		}
	}
	for _, c := range key {
		if c <= ' ' || c == 0x7f || strings.ContainsRune(`"',;\|`, c) {
			return false
		}
	}
	return true
}

// oneLine makes a value safe to print inside a configuration comment.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func numericID(id string) bool {
	if id == "" {
		return false
	}
	for _, c := range id {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

const draftHeader = `# modsec-sum: DRAFT rule exclusions
#
# These snippets are generated from audit log statistics. They are drafts:
# review every line before use. An exclusion that is too broad switches off
# protection against real attacks on that parameter or path.
`

// WriteExclusions prints draft ModSecurity configuration for items.
func WriteExclusions(w io.Writer, items []ExclusionItem, cfg ExclusionConfig) error {
	var b strings.Builder
	b.WriteString(draftHeader)
	if len(items) == 0 {
		b.WriteString("#\n# Nothing to exclude: no rule/path combination matched the selection.\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	if cfg.Global {
		writeGlobal(&b, items)
	} else {
		writeScoped(&b, items, cfg.IDStart)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeScoped(b *strings.Builder, items []ExclusionItem, id int) {
	b.WriteString(`#
# Runtime exclusions scoped by REQUEST_FILENAME (the path without the query
# string). Put them BEFORE the CRS rules are included, for example in
# REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf. Rule IDs start at ` + fmt.Sprint(id) + `;
# move them to a range that is free in your configuration.
`)
	byPath := map[string][]ExclusionItem{}
	var paths []string
	for _, it := range items {
		if _, ok := byPath[it.Path]; !ok {
			paths = append(paths, it.Path)
		}
		byPath[it.Path] = append(byPath[it.Path], it)
	}
	sort.Strings(paths)
	for _, p := range paths {
		group := byPath[p]
		fmt.Fprintf(b, "\n# %s\n", oneLine(p))
		if !safePath(p) {
			b.WriteString("# skipped: the path contains characters that need manual escaping\n")
			continue
		}
		var actions, manual, whole []string
		for _, it := range group {
			fmt.Fprintf(b, "#   %s %s: %d hits from %d client IPs\n", oneLine(it.RuleID), oneLine(it.Msg), it.Hits, it.DistinctIPs)
			if !numericID(it.RuleID) {
				manual = append(manual, it.RuleID+" (non-numeric rule id)")
				continue
			}
			for _, t := range it.Targets {
				if safeTarget(t) {
					actions = append(actions, fmt.Sprintf("ctl:ruleRemoveTargetById=%s;%s", it.RuleID, t))
				} else {
					manual = append(manual, it.RuleID+" on "+t)
				}
			}
			if len(it.Targets) == 0 {
				whole = append(whole, it.RuleID)
			}
		}
		for _, m := range manual {
			fmt.Fprintf(b, "#   not converted, review by hand: %s\n", oneLine(m))
		}
		if len(actions) > 0 {
			fmt.Fprintf(b, "SecRule REQUEST_FILENAME \"@streq %s\" \\\n    \"id:%d,\\\n    phase:1,\\\n    pass,\\\n    t:none,\\\n    nolog", p, id)
			id++
			for _, a := range actions {
				fmt.Fprintf(b, ",\\\n    %s", a)
			}
			b.WriteString("\"\n")
		}
		for _, r := range whole {
			fmt.Fprintf(b, "# No single matched variable was found for rule %s; removing the whole rule\n", r)
			b.WriteString("# for this path is a last resort, so this line is commented out:\n")
			fmt.Fprintf(b, "# SecRule REQUEST_FILENAME \"@streq %s\" \"id:%d,phase:1,pass,t:none,nolog,ctl:ruleRemoveById=%s\"\n", p, id, r)
			id++
		}
	}
}

func writeGlobal(b *strings.Builder, items []ExclusionItem) {
	b.WriteString(`#
# SecRuleUpdateTargetById applies to EVERY URI. Prefer the default scoped
# output unless the variable is harmless everywhere. Put these lines AFTER
# the CRS rules are included, for example in
# RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf.
`)
	type key struct{ rule, target string }
	paths := map[key][]string{}
	hits := map[key]int{}
	msgs := map[string]string{}
	var keys []key
	var manual []string
	for _, it := range items {
		msgs[it.RuleID] = it.Msg
		for _, t := range it.Targets {
			if !numericID(it.RuleID) || !safeTarget(t) {
				manual = append(manual, it.RuleID+" on "+t+" at "+it.Path)
				continue
			}
			k := key{it.RuleID, t}
			if _, ok := paths[k]; !ok {
				keys = append(keys, k)
			}
			paths[k] = append(paths[k], it.Path)
			hits[k] += it.Hits
		}
		if len(it.Targets) == 0 {
			manual = append(manual, it.RuleID+" at "+it.Path+" (no matched variable found)")
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].rule != keys[j].rule {
			return keys[i].rule < keys[j].rule
		}
		return keys[i].target < keys[j].target
	})
	for _, k := range keys {
		ps := paths[k]
		shown := ps
		more := ""
		if len(shown) > 3 {
			shown = shown[:3]
			more = fmt.Sprintf(" and %d more", len(ps)-3)
		}
		fmt.Fprintf(b, "\n# %s %s: %d hits on %s%s\n", k.rule, oneLine(msgs[k.rule]), hits[k], oneLine(strings.Join(shown, ", ")), more)
		fmt.Fprintf(b, "SecRuleUpdateTargetById %s \"!%s\"\n", k.rule, k.target)
	}
	if len(manual) > 0 {
		b.WriteString("\n")
		for _, m := range manual {
			fmt.Fprintf(b, "# not converted, review by hand: %s\n", oneLine(m))
		}
	}
}
