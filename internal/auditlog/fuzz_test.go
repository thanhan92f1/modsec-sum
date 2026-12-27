package auditlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func addSeeds(f *testing.F) {
	for _, name := range []string{"v2-serial.log", "v3-serial.log", "v2.json", "v3.json", "truncated.log"} {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte("--a-A--\n[x] \n--a-H--\nMessage: [id \"\"]\n"))
	f.Add([]byte(`{"transaction":{"messages":[{"details":{"ruleId":{}}}]}}`))
	f.Add([]byte{0x1f, 0x8b, 0x08})
}

// FuzzParse checks that arbitrary input never panics and that every
// transaction handed out is internally consistent.
func FuzzParse(f *testing.F) {
	addSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		opt := Options{MaxLineBytes: 512, MaxRecordBytes: 4096}
		_, _ = Parse(strings.NewReader(string(data)), "fuzz", opt, func(tx *Transaction) error {
			if tx.Format == "" {
				t.Fatal("transaction without format")
			}
			for _, r := range tx.Rules {
				if r.ID == "" {
					t.Fatal("rule without id")
				}
			}
			if tx.DetectionOnly && tx.Interrupted {
				t.Fatal("detection-only transaction marked as interrupted")
			}
			_ = tx.Path()
			return nil
		})
	})
}

// FuzzParseMessage checks the message tag scanner on arbitrary lines.
func FuzzParseMessage(f *testing.F) {
	f.Add(`Message: Warning. Pattern match "x" at ARGS:a. [id "1"] [msg "m"] [tag "t"]`)
	f.Add(`[id "\"] [x "`)
	f.Add("ModSecurity: Access denied against variable `ARGS:a' [id \"2\"]")
	f.Fuzz(func(t *testing.T, line string) {
		m, ok := ParseMessage(line)
		if ok && m.ID == "" {
			t.Fatal("ok without id")
		}
		if ok && len(m.Msg) > len(line) {
			t.Fatal("msg longer than input")
		}
	})
}
