package auditlog

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Options bounds the memory used while parsing.
type Options struct {
	// MaxLineBytes is the longest native-format line that is kept; the rest
	// of a longer line is discarded. Default 1 MiB.
	MaxLineBytes int
	// MaxRecordBytes caps one JSON record and the bytes kept per native
	// transaction. Larger JSON records are skipped. Default 32 MiB.
	MaxRecordBytes int
}

func (o Options) withDefaults() Options {
	if o.MaxLineBytes <= 0 {
		o.MaxLineBytes = 1 << 20
	}
	if o.MaxRecordBytes <= 0 {
		o.MaxRecordBytes = 32 << 20
	}
	return o
}

const maxWarnings = 20

// Stats describes what a parse run saw.
type Stats struct {
	Files        int      `json:"files"`
	Transactions int      `json:"transactions"`
	Skipped      int      `json:"skipped"`
	Warnings     []string `json:"warnings,omitempty"`
	// MoreWarnings counts warnings beyond the first maxWarnings.
	MoreWarnings int `json:"more_warnings,omitempty"`
}

func (s *Stats) warnf(format string, args ...any) {
	if len(s.Warnings) < maxWarnings {
		s.Warnings = append(s.Warnings, fmt.Sprintf(format, args...))
	} else {
		s.MoreWarnings++
	}
}

func (s *Stats) skipf(format string, args ...any) {
	s.Skipped++
	s.warnf(format, args...)
}

// Merge adds the counters and warnings of o to s.
func (s *Stats) Merge(o Stats) {
	s.Files += o.Files
	s.Transactions += o.Transactions
	s.Skipped += o.Skipped
	for _, w := range o.Warnings {
		s.warnf("%s", w)
	}
	s.MoreWarnings += o.MoreWarnings
}

// Handler receives each parsed transaction. Returning an error stops parsing
// and the error is returned by Parse.
type Handler func(*Transaction) error

// Parse reads one audit log stream, gzip-compressed or not, detects whether
// it holds native or JSON records and calls fn for each transaction.
func Parse(r io.Reader, source string, opt Options, fn Handler) (Stats, error) {
	opt = opt.withDefaults()
	st := Stats{Files: 1}
	br := bufio.NewReaderSize(r, 64<<10)
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return st, fmt.Errorf("%s: %w", source, err)
		}
		defer zr.Close()
		br = bufio.NewReaderSize(zr, 64<<10)
	}
	if bom, _ := br.Peek(3); bytes.Equal(bom, []byte{0xEF, 0xBB, 0xBF}) {
		_, _ = br.Discard(3)
	}
	count := func(tx *Transaction) error {
		st.Transactions++
		return fn(tx)
	}
	var err error
	if looksLikeJSON(br) {
		err = parseJSON(br, source, opt, &st, count)
	} else {
		err = parseNative(br, source, opt, &st, count)
	}
	if err != nil {
		return st, fmt.Errorf("%s: %w", source, err)
	}
	return st, nil
}

func looksLikeJSON(br *bufio.Reader) bool {
	peek, _ := br.Peek(4096)
	for _, c := range peek {
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '{':
			return true
		default:
			return false
		}
	}
	return false
}

// ParsePath parses a file, every regular file below a directory (the
// storage tree of SecAuditLogType Concurrent) or, for "-", stdin.
func ParsePath(path string, stdin io.Reader, opt Options, fn Handler) (Stats, error) {
	if path == "-" {
		return Parse(stdin, "<stdin>", opt, fn)
	}
	info, err := os.Stat(path)
	if err != nil {
		return Stats{}, err
	}
	if !info.IsDir() {
		return parseFile(path, opt, fn)
	}
	var total Stats
	walkErr := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == path {
				return err
			}
			total.warnf("%v", err)
			return nil
		}
		if d.IsDir() {
			if p != path && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		st, err := parseFile(p, opt, fn)
		total.Merge(st)
		if err != nil {
			var stop *stopError
			if errors.As(err, &stop) {
				return err
			}
			total.skipf("%v", err)
		}
		return nil
	})
	var stop *stopError
	if errors.As(walkErr, &stop) {
		return total, stop.err
	}
	return total, walkErr
}

// stopError marks an error returned by the handler, so that directory walks
// stop instead of treating it as a per-file problem.
type stopError struct{ err error }

func (e *stopError) Error() string { return e.err.Error() }
func (e *stopError) Unwrap() error { return e.err }

func parseFile(path string, opt Options, fn Handler) (Stats, error) {
	f, err := os.Open(path)
	if err != nil {
		return Stats{}, err
	}
	defer f.Close()
	wrapped := func(tx *Transaction) error {
		if err := fn(tx); err != nil {
			return &stopError{err: err}
		}
		return nil
	}
	return Parse(f, path, opt, wrapped)
}

// lineReader returns lines without their terminator, truncating lines longer
// than max so that a single huge line cannot exhaust memory.
type lineReader struct {
	r   *bufio.Reader
	max int
	buf []byte
}

func (lr *lineReader) next() (line []byte, truncated bool, err error) {
	lr.buf = lr.buf[:0]
	read := false
	for {
		chunk, rerr := lr.r.ReadSlice('\n')
		if len(chunk) > 0 {
			read = true
			room := lr.max - len(lr.buf)
			if len(chunk) <= room {
				lr.buf = append(lr.buf, chunk...)
			} else {
				if room > 0 {
					lr.buf = append(lr.buf, chunk[:room]...)
				}
				truncated = true
			}
		}
		if errors.Is(rerr, bufio.ErrBufferFull) {
			continue
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) && read {
				break
			}
			return nil, false, rerr
		}
		break
	}
	line = bytes.TrimRight(lr.buf, "\r\n")
	return line, truncated, nil
}
