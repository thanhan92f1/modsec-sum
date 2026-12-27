package auditlog

import (
	"regexp"
	"strconv"
	"strings"
)

// RuleMatch is one rule message attached to a transaction.
type RuleMatch struct {
	ID       string   `json:"id"`
	Msg      string   `json:"msg,omitempty"`
	Severity string   `json:"severity,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Data     string   `json:"data,omitempty"`
	File     string   `json:"file,omitempty"`
	Line     int      `json:"line,omitempty"`
	// Target is the variable the rule matched, e.g. "ARGS:comment" or
	// "REQUEST_HEADERS:User-Agent", when it can be recovered from the message.
	Target string `json:"target,omitempty"`
	// Disruptive is set for messages that report an interruption
	// ("Access denied with code 403 ...").
	Disruptive bool `json:"disruptive,omitempty"`

	// uri and hostname come from the [uri "..."] and [hostname "..."] tags
	// that libmodsecurity adds; they are fallbacks when section B is absent.
	uri      string
	hostname string
}

var severityNames = [...]string{"EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"}

// NormalizeSeverity maps numeric syslog severities (as logged by
// libmodsecurity) to the names used by ModSecurity v2 and the CRS.
func NormalizeSeverity(s string) string {
	s = strings.TrimSpace(s)
	if len(s) == 1 && s[0] >= '0' && s[0] <= '7' {
		return severityNames[s[0]-'0']
	}
	return strings.ToUpper(s)
}

type tag struct {
	key, value string
}

// splitTags separates the free-text part of a message from its
// [key "value"] tags. Inside values, \" and \\ are unescaped.
func splitTags(s string) (string, []tag) {
	var tags []tag
	first := -1
	i := 0
	for i < len(s) {
		j := strings.IndexByte(s[i:], '[')
		if j < 0 {
			break
		}
		start := i + j
		k := start + 1
		for k < len(s) && (s[k] >= 'a' && s[k] <= 'z' || s[k] == '_') {
			k++
		}
		if k == start+1 || k+1 >= len(s) || s[k] != ' ' || s[k+1] != '"' {
			i = start + 1
			continue
		}
		key := s[start+1 : k]
		var b strings.Builder
		p := k + 2
		closed := false
		for p < len(s) {
			c := s[p]
			if c == '\\' && p+1 < len(s) && (s[p+1] == '"' || s[p+1] == '\\') {
				b.WriteByte(s[p+1])
				p += 2
				continue
			}
			if c == '"' && p+1 < len(s) && s[p+1] == ']' {
				closed = true
				p += 2
				break
			}
			b.WriteByte(c)
			p++
		}
		if !closed {
			// The rest of the line cannot hold a complete tag either.
			break
		}
		if first < 0 {
			first = start
		}
		tags = append(tags, tag{key: key, value: b.String()})
		i = p
	}
	desc := s
	if first >= 0 {
		desc = s[:first]
	}
	return strings.TrimSpace(desc), tags
}

// ParseMessage parses one rule message as written in section H ("Message:"
// lines in v2, "ModSecurity:" lines in v3) or in the v2 JSON messages array.
// ok is false when the message carries no rule id.
func ParseMessage(line string) (RuleMatch, bool) {
	s := strings.TrimSpace(line)
	s = strings.TrimPrefix(s, "Message:")
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "ModSecurity:")
	s = strings.TrimSpace(s)
	desc, tags := splitTags(s)
	var m RuleMatch
	for _, t := range tags {
		switch t.key {
		case "id":
			m.ID = strings.TrimSpace(t.value)
		case "msg":
			m.Msg = t.value
		case "severity":
			m.Severity = NormalizeSeverity(t.value)
		case "tag":
			m.Tags = append(m.Tags, t.value)
		case "data":
			m.Data = t.value
		case "file":
			m.File = t.value
		case "line":
			m.Line, _ = strconv.Atoi(strings.TrimSpace(t.value))
		case "uri":
			m.uri = t.value
		case "hostname":
			m.hostname = t.value
		}
	}
	if m.ID == "" {
		return RuleMatch{}, false
	}
	m.Disruptive = isDisruptive(desc)
	m.Target = extractTarget(desc, m.Data)
	return m, true
}

func isDisruptive(desc string) bool {
	desc = strings.TrimPrefix(desc, "ModSecurity: ")
	return strings.HasPrefix(desc, "Access denied") || strings.Contains(desc, ". Access denied with code")
}

var (
	reV3Variable = regexp.MustCompile("against variable `([^'`]+)'")
	reFoundIn    = regexp.MustCompile(`found within ([A-Z_]+(?::\S*?)?): `)
	reAtTarget   = regexp.MustCompile(`\bat ([A-Z_]+(?::\S+?)?)\.(?:\s|$)`)
)

// extractTarget recovers the matched variable from the message text or the
// data tag. Internal variables (TX, MATCHED_VAR...) are not useful for rule
// exclusions and are dropped.
func extractTarget(desc, data string) string {
	var cand string
	if m := reV3Variable.FindStringSubmatch(desc); m != nil {
		cand = m[1]
	} else if m := reFoundIn.FindStringSubmatch(data); m != nil {
		cand = m[1]
	} else if all := reAtTarget.FindAllStringSubmatch(desc, -1); len(all) > 0 {
		cand = all[len(all)-1][1]
	}
	cand = strings.TrimSpace(cand)
	upper := strings.ToUpper(cand)
	for _, internal := range []string{"TX", "MATCHED_VAR", "MATCHED_VARS", "IP", "SESSION", "GLOBAL", "RULE"} {
		if upper == internal || strings.HasPrefix(upper, internal+":") {
			return ""
		}
	}
	return cand
}

var (
	reInboundBlocking  = regexp.MustCompile(`Inbound Scores?: blocking=(\d+)`)
	reOutboundBlocking = regexp.MustCompile(`Outbound Scores?: blocking=(\d+)`)
	reScoreValue       = regexp.MustCompile(`(?:Total (?:Inbound |Outbound )?Score:|score) ?(\d+)`)
)

// computeScores reads the anomaly scores reported by the CRS blocking
// evaluation (949110, 959100) and correlation (980xxx) rules.
func (t *Transaction) computeScores() {
	for _, r := range t.Rules {
		text := r.Msg + " " + r.Data
		if m := reInboundBlocking.FindStringSubmatch(text); m != nil {
			t.InboundScore = max(t.InboundScore, atoiSafe(m[1]))
		}
		if m := reOutboundBlocking.FindStringSubmatch(text); m != nil {
			t.OutboundScore = max(t.OutboundScore, atoiSafe(m[1]))
		}
		switch {
		case strings.Contains(text, "Outbound Anomaly Score Exceeded"):
			if m := reScoreValue.FindStringSubmatch(text); m != nil {
				t.OutboundScore = max(t.OutboundScore, atoiSafe(m[1]))
			}
		case strings.Contains(text, "Inbound Anomaly Score Exceeded"):
			if m := reScoreValue.FindStringSubmatch(text); m != nil {
				t.InboundScore = max(t.InboundScore, atoiSafe(m[1]))
			}
		}
	}
}

func atoiSafe(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0
	}
	return n
}
