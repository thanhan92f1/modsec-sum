// Package auditlog parses ModSecurity audit logs written by ModSecurity v2
// and libmodsecurity v3: the native serial format, concurrent-mode directory
// trees (one file per transaction) and the JSON format.
//
// The parser is streaming: transactions are handed to a callback one at a
// time and only the sections needed for reporting (A, B, F and H, or the
// equivalent JSON fields) are kept, with hard limits on line and record size.
package auditlog

import (
	"net/netip"
	"strings"
	"time"
)

// Input formats reported in Transaction.Format.
const (
	FormatNativeV2 = "native-v2"
	FormatNativeV3 = "native-v3"
	FormatJSONV2   = "json-v2"
	FormatJSONV3   = "json-v3"
)

// Transaction is one audited HTTP transaction.
type Transaction struct {
	ID            string      `json:"id,omitempty"`
	Time          time.Time   `json:"time"`
	ClientIP      string      `json:"client_ip,omitempty"`
	ClientPort    int         `json:"client_port,omitempty"`
	ServerIP      string      `json:"server_ip,omitempty"`
	ServerPort    int         `json:"server_port,omitempty"`
	Host          string      `json:"host,omitempty"`
	Method        string      `json:"method,omitempty"`
	URI           string      `json:"uri,omitempty"`
	Protocol      string      `json:"protocol,omitempty"`
	Status        int         `json:"status,omitempty"`
	Interrupted   bool        `json:"interrupted"`
	DetectionOnly bool        `json:"detection_only,omitempty"`
	InboundScore  int         `json:"inbound_score,omitempty"`
	OutboundScore int         `json:"outbound_score,omitempty"`
	Rules         []RuleMatch `json:"rules,omitempty"`
	Format        string      `json:"format"`
	Source        string      `json:"source,omitempty"`
	// Partial is set when the record ended before its trailer (section Z),
	// for example because the log was truncated or rotated mid-write.
	Partial bool `json:"partial,omitempty"`
}

// Path returns the request path without query string or fragment, which is
// what ModSecurity exposes as REQUEST_FILENAME. Absolute-form request
// targets ("http://host/path") are reduced to their path.
func (t *Transaction) Path() string {
	return RequestPath(t.URI)
}

// RequestPath strips the query string, fragment and any scheme/authority
// from a request target.
func RequestPath(uri string) string {
	lower := strings.ToLower(uri)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		rest := uri[strings.Index(uri, "://")+3:]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			uri = rest[i:]
		} else {
			uri = "/"
		}
	}
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		uri = uri[:i]
	}
	if uri == "" {
		return "/"
	}
	return uri
}

// finalize derives fields that depend on the full set of messages.
func (t *Transaction) finalize() {
	for i := range t.Rules {
		if t.Rules[i].Disruptive {
			t.Interrupted = true
		}
	}
	if t.DetectionOnly {
		t.Interrupted = false
	}
	t.computeScores()
	if t.Host != "" {
		t.Host = normalizeHost(t.Host)
	}
	t.Time = t.Time.UTC()
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if strings.HasPrefix(h, "[") {
		if i := strings.IndexByte(h, ']'); i > 0 {
			return h[:i+1]
		}
		return h
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 && strings.Count(h, ":") == 1 {
		h = h[:i]
	}
	return strings.TrimSuffix(h, ".")
}

// AnonymizeIP truncates an IPv4 address to its /24 network and an IPv6
// address to its /48 network. Values that are not IP addresses are returned
// unchanged.
func AnonymizeIP(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	a = a.Unmap().WithZone("")
	bits := 24
	if a.Is6() {
		bits = 48
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return s
	}
	return p.Addr().String()
}

const auditTimeLayout = "02/Jan/2006:15:04:05 -0700"

// parseAuditTime parses the timestamp used in section A and in v2 JSON
// ("27/Dec/2026:10:15:32 +0000", optionally with fractional seconds).
func parseAuditTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{auditTimeLayout, time.ANSIC, time.RFC3339Nano, "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}
