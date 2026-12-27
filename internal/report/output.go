package report

import (
	"encoding/csv"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Table is a titled grid of cells used for text and CSV output.
type Table struct {
	Title   string
	Columns []string
	Rows    [][]string
}

func isNumeric(s string) bool {
	s = strings.TrimSuffix(s, "%")
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

// WriteText prints tables as aligned plain text. Numeric columns are
// right-aligned.
func WriteText(w io.Writer, tables []Table) error {
	var b strings.Builder
	for ti, t := range tables {
		if ti > 0 {
			b.WriteString("\n")
		}
		if t.Title != "" {
			b.WriteString(t.Title + "\n")
		}
		if len(t.Rows) == 0 {
			b.WriteString("  (none)\n")
			continue
		}
		widths := make([]int, len(t.Columns))
		numeric := make([]bool, len(t.Columns))
		for i, c := range t.Columns {
			widths[i] = utf8.RuneCountInString(c)
			numeric[i] = true
		}
		for _, row := range t.Rows {
			for i := range t.Columns {
				cell := cellAt(row, i)
				widths[i] = max(widths[i], utf8.RuneCountInString(cell))
				if cell != "" && !isNumeric(cell) {
					numeric[i] = false
				}
			}
		}
		writeRow := func(row []string, header bool) {
			b.WriteString(" ")
			for i := range t.Columns {
				cell := cellAt(row, i)
				pad := strings.Repeat(" ", widths[i]-utf8.RuneCountInString(cell))
				b.WriteString(" ")
				switch {
				case numeric[i] && !header:
					b.WriteString(pad + cell)
				case i == len(t.Columns)-1:
					b.WriteString(cell)
				default:
					b.WriteString(cell + pad)
				}
				if i < len(t.Columns)-1 {
					b.WriteString(" ")
				}
			}
			b.WriteString("\n")
		}
		writeRow(t.Columns, true)
		for _, row := range t.Rows {
			writeRow(row, false)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func cellAt(row []string, i int) string {
	if i < len(row) {
		return printable(row[i])
	}
	return ""
}

// printable replaces control characters so that log content cannot inject
// terminal escape sequences.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}

// WriteCSV prints tables as CSV. A single table is written as-is; with
// several tables every row is prefixed by a "section" column holding the
// table title.
func WriteCSV(w io.Writer, tables []Table) error {
	cw := csv.NewWriter(w)
	multi := len(tables) > 1
	for _, t := range tables {
		header := make([]string, 0, len(t.Columns)+1)
		if multi {
			header = append(header, "section")
		}
		header = append(header, t.Columns...)
		if err := cw.Write(header); err != nil {
			return err
		}
		for _, row := range t.Rows {
			out := make([]string, 0, len(row)+1)
			if multi {
				out = append(out, t.Title)
			}
			for _, cell := range row {
				out = append(out, csvSafe(cell))
			}
			if err := cw.Write(out); err != nil {
				return err
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

// csvSafe neutralises cells that spreadsheet programs would evaluate as
// formulas; log data is attacker controlled.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) && !isNumeric(s) {
		return "'" + s
	}
	return s
}

// Truncate shortens s to at most n runes, marking the cut with "...".
func Truncate(s string, n int) string {
	if n <= 0 || utf8.RuneCountInString(s) <= n {
		return s
	}
	if n <= 3 {
		return string([]rune(s)[:n])
	}
	return string([]rune(s)[:n-3]) + "..."
}
