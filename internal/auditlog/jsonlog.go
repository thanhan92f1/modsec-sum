package auditlog

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

func isEOF(err error) bool { return errors.Is(err, io.EOF) }

// flexInt accepts a JSON number or a numeric string; anything else is 0.
type flexInt int

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	n, err := strconv.ParseFloat(s, 64)
	if err != nil || n < 0 || n > math.MaxInt32 || math.IsNaN(n) {
		*f = 0
		return nil
	}
	*f = flexInt(n)
	return nil
}

// flexString accepts a JSON string, number or boolean and keeps its text.
type flexString string

func (f *flexString) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*f = flexString(s)
		return nil
	}
	t := strings.TrimSpace(string(b))
	if t == "null" || strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		*f = ""
		return nil
	}
	*f = flexString(t)
	return nil
}

type jsonEnvelope struct {
	Transaction json.RawMessage `json:"transaction"`
	Request     *jsonV2Request  `json:"request"`
	Response    *jsonV2Response `json:"response"`
	AuditData   *jsonV2Audit    `json:"audit_data"`
}

// ModSecurity v2 (SecAuditLogFormat JSON).
type jsonV2Txn struct {
	Time          string     `json:"time"`
	ID            flexString `json:"transaction_id"`
	RemoteAddress string     `json:"remote_address"`
	RemotePort    flexInt    `json:"remote_port"`
	LocalAddress  string     `json:"local_address"`
	LocalPort     flexInt    `json:"local_port"`
}

type jsonV2Request struct {
	RequestLine string         `json:"request_line"`
	Headers     map[string]any `json:"headers"`
}

type jsonV2Response struct {
	Protocol string  `json:"protocol"`
	Status   flexInt `json:"status"`
}

type jsonV2Audit struct {
	Messages []string `json:"messages"`
	Action   *struct {
		Intercepted bool `json:"intercepted"`
	} `json:"action"`
	EngineMode string `json:"engine_mode"`
}

// libmodsecurity v3.
type jsonV3Txn struct {
	ClientIP   string     `json:"client_ip"`
	TimeStamp  string     `json:"time_stamp"`
	ClientPort flexInt    `json:"client_port"`
	HostIP     string     `json:"host_ip"`
	HostPort   flexInt    `json:"host_port"`
	UniqueID   flexString `json:"unique_id"`
	Request    struct {
		Method      string         `json:"method"`
		HTTPVersion flexString     `json:"http_version"`
		URI         string         `json:"uri"`
		Headers     map[string]any `json:"headers"`
	} `json:"request"`
	Response struct {
		HTTPCode flexInt `json:"http_code"`
	} `json:"response"`
	Producer struct {
		SecRulesEngine string `json:"secrules_engine"`
	} `json:"producer"`
	Messages []jsonV3Message `json:"messages"`
}

type jsonV3Message struct {
	Message string `json:"message"`
	Details struct {
		Match      string     `json:"match"`
		RuleID     flexString `json:"ruleId"`
		File       string     `json:"file"`
		LineNumber flexString `json:"lineNumber"`
		Data       string     `json:"data"`
		Severity   flexString `json:"severity"`
		Tags       []string   `json:"tags"`
	} `json:"details"`
}

// blockingRules are the CRS rules that interrupt a transaction once the
// anomaly threshold is reached.
var blockingRules = map[string]bool{"949110": true, "949111": true, "959100": true, "959101": true}

// jsonSplitter cuts a byte stream into top-level JSON objects, which works
// for one-object-per-line logs as well as pretty-printed concurrent files.
type jsonSplitter struct {
	buf      []byte
	depth    int
	inStr    bool
	esc      bool
	skipLine bool
	stray    bool
	max      int
}

func (s *jsonSplitter) feed(data []byte, onObject func([]byte) error, onOversize func()) error {
	for _, c := range data {
		if s.skipLine {
			if c == '\n' {
				s.skipLine = false
			}
			continue
		}
		if s.depth == 0 {
			switch c {
			case '{':
				s.depth = 1
				s.inStr, s.esc = false, false
				s.buf = append(s.buf[:0], c)
			case ' ', '\t', '\r', '\n':
			default:
				s.stray = true
			}
			continue
		}
		s.buf = append(s.buf, c)
		if len(s.buf) > s.max {
			s.depth = 0
			s.buf = s.buf[:0]
			s.skipLine = true
			onOversize()
			continue
		}
		switch {
		case s.esc:
			s.esc = false
		case s.inStr:
			if c == '\\' {
				s.esc = true
			} else if c == '"' {
				s.inStr = false
			}
		case c == '"':
			s.inStr = true
		case c == '{' || c == '[':
			s.depth++
		case c == '}' || c == ']':
			s.depth--
			if s.depth == 0 {
				if err := onObject(s.buf); err != nil {
					return err
				}
				s.buf = s.buf[:0]
			}
		}
	}
	return nil
}

func parseJSON(br *bufio.Reader, source string, opt Options, st *Stats, emit Handler) error {
	sp := &jsonSplitter{max: opt.MaxRecordBytes}
	record := 0
	onObject := func(b []byte) error {
		record++
		tx, err := decodeJSONRecord(b)
		if err != nil {
			st.skipf("%s: JSON record %d: %v", source, record, err)
			return nil
		}
		tx.Source = source
		return emit(tx)
	}
	onOversize := func() {
		record++
		st.skipf("%s: JSON record %d exceeds %d bytes", source, record, opt.MaxRecordBytes)
	}
	chunk := make([]byte, 64<<10)
	for {
		n, err := br.Read(chunk)
		if n > 0 {
			if ferr := sp.feed(chunk[:n], onObject, onOversize); ferr != nil {
				return ferr
			}
		}
		if err != nil {
			if isEOF(err) {
				break
			}
			return err
		}
	}
	if sp.depth > 0 {
		st.skipf("%s: last JSON record is truncated", source)
	}
	if sp.stray {
		st.warnf("%s: ignored data outside JSON objects", source)
	}
	return nil
}

func decodeJSONRecord(b []byte) (*Transaction, error) {
	var env jsonEnvelope
	if err := json.Unmarshal(b, &env); err != nil {
		return nil, err
	}
	if len(env.Transaction) == 0 {
		return nil, errors.New(`no "transaction" object`)
	}
	if env.AuditData != nil || env.Request != nil {
		return decodeV2(&env)
	}
	return decodeV3(env.Transaction)
}

func decodeV2(env *jsonEnvelope) (*Transaction, error) {
	var t jsonV2Txn
	if err := json.Unmarshal(env.Transaction, &t); err != nil {
		return nil, fmt.Errorf("transaction: %w", err)
	}
	tx := &Transaction{
		Format:     FormatJSONV2,
		ID:         string(t.ID),
		ClientIP:   t.RemoteAddress,
		ClientPort: int(t.RemotePort),
		ServerIP:   t.LocalAddress,
		ServerPort: int(t.LocalPort),
	}
	tx.Time, _ = parseAuditTime(t.Time)
	if env.Request != nil {
		f := strings.Fields(env.Request.RequestLine)
		if len(f) > 0 {
			tx.Method = f[0]
		}
		if len(f) > 1 {
			tx.URI = f[1]
		}
		if len(f) > 2 {
			tx.Protocol = f[2]
		}
		tx.Host = headerValue(env.Request.Headers, "host")
	}
	if env.Response != nil {
		tx.Status = int(env.Response.Status)
		if tx.Protocol == "" {
			tx.Protocol = env.Response.Protocol
		}
	}
	if a := env.AuditData; a != nil {
		for _, msg := range a.Messages {
			if m, ok := ParseMessage(msg); ok {
				tx.Rules = append(tx.Rules, m)
			}
		}
		if a.Action != nil && a.Action.Intercepted {
			tx.Interrupted = true
		}
		if strings.Contains(strings.ToUpper(a.EngineMode), "DETECTION_ONLY") {
			tx.DetectionOnly = true
		}
	}
	tx.finalize()
	return tx, nil
}

func decodeV3(raw json.RawMessage) (*Transaction, error) {
	var t jsonV3Txn
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, fmt.Errorf("transaction: %w", err)
	}
	tx := &Transaction{
		Format:     FormatJSONV3,
		ID:         string(t.UniqueID),
		ClientIP:   t.ClientIP,
		ClientPort: int(t.ClientPort),
		ServerIP:   t.HostIP,
		ServerPort: int(t.HostPort),
		Method:     t.Request.Method,
		URI:        t.Request.URI,
		Status:     int(t.Response.HTTPCode),
		Host:       headerValue(t.Request.Headers, "host"),
	}
	if v := string(t.Request.HTTPVersion); v != "" {
		tx.Protocol = "HTTP/" + v
	}
	tx.Time, _ = parseAuditTime(t.TimeStamp)
	tx.DetectionOnly = strings.EqualFold(t.Producer.SecRulesEngine, "DetectionOnly")
	blocking := false
	for _, msg := range t.Messages {
		d := msg.Details
		id := strings.TrimSpace(string(d.RuleID))
		if id == "" {
			continue
		}
		m := RuleMatch{
			ID:         id,
			Msg:        msg.Message,
			Severity:   NormalizeSeverity(string(d.Severity)),
			Tags:       d.Tags,
			Data:       d.Data,
			File:       d.File,
			Disruptive: isDisruptive(d.Match),
			Target:     extractTarget(d.Match, d.Data),
		}
		m.Line, _ = strconv.Atoi(strings.TrimSpace(string(d.LineNumber)))
		if blockingRules[id] {
			blocking = true
		}
		tx.Rules = append(tx.Rules, m)
	}
	// libmodsecurity's JSON log has no explicit interruption flag; treat a
	// blocking-evaluation rule plus an error status as an interruption.
	if blocking && tx.Status >= 400 {
		tx.Interrupted = true
	}
	tx.finalize()
	return tx, nil
}

func headerValue(h map[string]any, name string) string {
	for k, v := range h {
		if !strings.EqualFold(k, name) {
			continue
		}
		switch val := v.(type) {
		case string:
			return val
		case []any:
			if len(val) > 0 {
				if s, ok := val[0].(string); ok {
					return s
				}
			}
		}
	}
	return ""
}
