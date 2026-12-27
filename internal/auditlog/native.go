package auditlog

import (
	"bufio"
	"regexp"
	"strconv"
	"strings"
)

// boundaryRe matches section boundaries: "--a1b2c3d4-A--" (v2) and
// "---ZcwRfeVO---A--" (libmodsecurity v3).
var boundaryRe = regexp.MustCompile(`^-{2,}([A-Za-z0-9_@.+=]+)-+([A-Z])-{2,}\s*$`)

const (
	maxHeaderLines = 256
	maxHLines      = 4096
)

type nativeTx struct {
	id      string
	v3      bool
	section byte
	a       string
	b       []string
	f       []string
	h       []string
	doneB   bool
	doneF   bool
	size    int
	dropped bool
}

type nativeParser struct {
	opt    Options
	source string
	st     *Stats
	emit   Handler
	cur    *nativeTx
}

func parseNative(br *bufio.Reader, source string, opt Options, st *Stats, emit Handler) error {
	p := &nativeParser{opt: opt, source: source, st: st, emit: emit}
	lr := &lineReader{r: br, max: opt.MaxLineBytes}
	sawBoundary := false
	for {
		raw, _, err := lr.next()
		if err != nil {
			if isEOF(err) {
				break
			}
			if ferr := p.finish(true); ferr != nil {
				return ferr
			}
			return err
		}
		if len(raw) >= 6 && raw[0] == '-' && raw[1] == '-' {
			if m := boundaryRe.FindSubmatch(raw); m != nil {
				sawBoundary = true
				v3 := len(raw) > 2 && raw[2] == '-'
				if err := p.boundary(string(m[1]), m[2][0], v3); err != nil {
					return err
				}
				continue
			}
		}
		p.line(raw)
	}
	if err := p.finish(true); err != nil {
		return err
	}
	if !sawBoundary && st.Transactions == 0 {
		st.warnf("%s: no audit log records found (not a ModSecurity audit log?)", source)
	}
	return nil
}

func (p *nativeParser) boundary(id string, sec byte, v3 bool) error {
	switch {
	case sec == 'A':
		if err := p.finish(true); err != nil {
			return err
		}
		p.cur = &nativeTx{id: id, v3: v3, section: 'A'}
	case p.cur == nil:
		// A section of a record whose header we never saw; ignore it.
		return nil
	case p.cur.id != id:
		if err := p.finish(true); err != nil {
			return err
		}
		p.st.skipf("%s: section %c of record %s without its A section", p.source, sec, id)
	case sec == 'Z':
		return p.finish(false)
	default:
		p.cur.section = sec
	}
	return nil
}

func (p *nativeParser) line(raw []byte) {
	tx := p.cur
	if tx == nil {
		return
	}
	switch tx.section {
	case 'A':
		if tx.a == "" && len(strings.TrimSpace(string(raw))) > 0 {
			tx.a = p.keep(tx, raw)
		}
	case 'B':
		tx.b, tx.doneB = p.header(tx, tx.b, tx.doneB, raw)
	case 'F':
		tx.f, tx.doneF = p.header(tx, tx.f, tx.doneF, raw)
	case 'H':
		if len(raw) > 0 && len(tx.h) < maxHLines {
			if s := p.keep(tx, raw); s != "" {
				tx.h = append(tx.h, s)
			}
		}
	}
}

// header collects the start line and headers of section B or F, stopping at
// the blank line that ends the header block.
func (p *nativeParser) header(tx *nativeTx, lines []string, done bool, raw []byte) ([]string, bool) {
	if done {
		return lines, true
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return lines, len(lines) > 0
	}
	if len(lines) >= maxHeaderLines {
		return lines, true
	}
	if s := p.keep(tx, raw); s != "" {
		lines = append(lines, s)
	}
	return lines, false
}

// keep copies a line if the per-transaction budget allows it.
func (p *nativeParser) keep(tx *nativeTx, raw []byte) string {
	if tx.size+len(raw) > p.opt.MaxRecordBytes {
		tx.dropped = true
		return ""
	}
	tx.size += len(raw)
	return string(raw)
}

func (p *nativeParser) finish(partial bool) error {
	n := p.cur
	p.cur = nil
	if n == nil {
		return nil
	}
	if n.a == "" {
		p.st.skipf("%s: record %s has no usable A section", p.source, n.id)
		return nil
	}
	tx := &Transaction{Source: p.source, Format: FormatNativeV2, Partial: partial}
	if n.v3 {
		tx.Format = FormatNativeV3
	}
	if partial {
		p.st.warnf("%s: record %s ends without a Z section", p.source, n.id)
	}
	if n.dropped {
		p.st.warnf("%s: record %s exceeds the size limit; some lines were dropped", p.source, n.id)
	}
	parseSectionA(tx, n.a)
	parseSectionB(tx, n.b)
	parseSectionF(tx, n.f)
	parseSectionH(tx, n.h)
	tx.finalize()
	return p.emit(tx)
}

func parseSectionA(tx *Transaction, line string) {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "[") {
		if end := strings.IndexByte(line, ']'); end > 0 {
			if t, ok := parseAuditTime(line[1:end]); ok {
				tx.Time = t
			}
			line = line[end+1:]
		}
	}
	f := strings.Fields(line)
	if len(f) > 0 {
		tx.ID = f[0]
	}
	if len(f) > 1 {
		tx.ClientIP = f[1]
	}
	if len(f) > 2 {
		tx.ClientPort, _ = strconv.Atoi(f[2])
	}
	if len(f) > 3 {
		tx.ServerIP = f[3]
	}
	if len(f) > 4 {
		tx.ServerPort, _ = strconv.Atoi(f[4])
	}
}

func parseSectionB(tx *Transaction, lines []string) {
	if len(lines) == 0 {
		return
	}
	f := strings.Fields(lines[0])
	if len(f) > 0 {
		tx.Method = f[0]
	}
	if len(f) > 1 {
		tx.URI = f[1]
	}
	if len(f) > 2 {
		tx.Protocol = f[2]
	}
	for _, h := range lines[1:] {
		name, value, ok := strings.Cut(h, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if strings.EqualFold(name, "host") && tx.Host == "" {
			tx.Host = strings.TrimSpace(value)
		}
	}
}

func parseSectionF(tx *Transaction, lines []string) {
	if len(lines) == 0 {
		return
	}
	f := strings.Fields(lines[0])
	if len(f) > 1 {
		if n, err := strconv.Atoi(f[1]); err == nil && n >= 100 && n <= 999 {
			tx.Status = n
		}
	}
}

func parseSectionH(tx *Transaction, lines []string) {
	for _, l := range lines {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "Message:"), strings.HasPrefix(l, "ModSecurity:"):
			if m, ok := ParseMessage(l); ok {
				if tx.URI == "" && m.uri != "" {
					tx.URI = m.uri
				}
				if tx.Host == "" && m.hostname != "" {
					tx.Host = m.hostname
				}
				tx.Rules = append(tx.Rules, m)
			}
		case strings.HasPrefix(l, "Action:"):
			if strings.Contains(l, "Intercepted") {
				tx.Interrupted = true
			}
		case strings.HasPrefix(l, "Engine-Mode:"):
			if strings.Contains(strings.ToUpper(l), "DETECTION_ONLY") {
				tx.DetectionOnly = true
			}
		}
	}
}
