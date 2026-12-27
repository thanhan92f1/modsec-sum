package auditlog

import (
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func parseFileT(t *testing.T, name string) ([]*Transaction, Stats) {
	t.Helper()
	var got []*Transaction
	st, err := ParsePath(filepath.Join("testdata", name), nil, Options{}, func(tx *Transaction) error {
		got = append(got, tx)
		return nil
	})
	if err != nil {
		t.Fatalf("ParsePath(%s): %v", name, err)
	}
	return got, st
}

func ruleIDs(tx *Transaction) string {
	ids := make([]string, 0, len(tx.Rules))
	for _, r := range tx.Rules {
		ids = append(ids, r.ID)
	}
	return strings.Join(ids, ",")
}

func TestNativeV2(t *testing.T) {
	txs, st := parseFileT(t, "v2-serial.log")
	if len(txs) != 2 || st.Transactions != 2 || st.Skipped != 0 {
		t.Fatalf("got %d transactions, stats %+v", len(txs), st)
	}
	a := txs[0]
	if a.Format != FormatNativeV2 || a.ID != "X2abcdefAAAAAAAAAAAAAAAB" {
		t.Errorf("format/id = %s/%s", a.Format, a.ID)
	}
	if want := time.Date(2026, 12, 27, 10, 15, 32, 0, time.UTC); !a.Time.Equal(want) {
		t.Errorf("time = %v, want %v", a.Time, want)
	}
	if a.ClientIP != "203.0.113.10" || a.ClientPort != 51514 || a.ServerIP != "192.0.2.10" || a.ServerPort != 443 {
		t.Errorf("addresses = %+v", a)
	}
	if a.Method != "GET" || a.URI != "/search.php?q=1%27+or+1%3D1" || a.Path() != "/search.php" || a.Host != "www.example.com" {
		t.Errorf("request = %s %s host %s", a.Method, a.URI, a.Host)
	}
	if a.Status != 403 || !a.Interrupted || a.DetectionOnly || a.Partial {
		t.Errorf("status=%d interrupted=%v detection=%v partial=%v", a.Status, a.Interrupted, a.DetectionOnly, a.Partial)
	}
	// The Apache-Error line repeats the 942100 message and must not be counted.
	if got := ruleIDs(a); got != "942100,949110,980130" {
		t.Errorf("rules = %s", got)
	}
	r := a.Rules[0]
	if r.Msg != "SQL Injection Attack Detected via libinjection" || r.Severity != "CRITICAL" || r.Line != 65 ||
		r.Target != "ARGS:q" || r.Disruptive || len(r.Tags) != 5 || r.Tags[3] != "attack-sqli" ||
		!strings.HasSuffix(r.File, "REQUEST-942-APPLICATION-ATTACK-SQLI.conf") {
		t.Errorf("942100 = %+v", r)
	}
	if !a.Rules[1].Disruptive || a.Rules[1].Target != "" {
		t.Errorf("949110 = %+v", a.Rules[1])
	}
	if a.InboundScore != 5 {
		t.Errorf("inbound score = %d", a.InboundScore)
	}

	b := txs[1]
	if b.ClientIP != "2001:db8::25" || b.Host != "blog.example.com" || b.Method != "POST" || b.Status != 200 {
		t.Errorf("second = %+v", b)
	}
	if !b.DetectionOnly || b.Interrupted {
		t.Errorf("detection-only flags = %v/%v", b.DetectionOnly, b.Interrupted)
	}
	if b.Time.Nanosecond() != 123456000 {
		t.Errorf("fractional seconds lost: %v", b.Time)
	}
	if got := ruleIDs(b); got != "913100,942360" {
		t.Errorf("rules = %s", got)
	}
	if b.Rules[0].Target != "REQUEST_HEADERS:User-Agent" || b.Rules[1].Target != "ARGS:comment" {
		t.Errorf("targets = %q, %q", b.Rules[0].Target, b.Rules[1].Target)
	}
}

func TestNativeV3(t *testing.T) {
	txs, _ := parseFileT(t, "v3-serial.log")
	if len(txs) != 2 {
		t.Fatalf("got %d transactions", len(txs))
	}
	a := txs[0]
	if a.Format != FormatNativeV3 || a.ID != "179836932912.345678" || a.Host != "shop.example.com" || a.Status != 403 {
		t.Errorf("first = %+v", a)
	}
	if !a.Interrupted || a.InboundScore != 5 {
		t.Errorf("interrupted=%v score=%d", a.Interrupted, a.InboundScore)
	}
	if got := ruleIDs(a); got != "930120,949110" {
		t.Errorf("rules = %s", got)
	}
	if r := a.Rules[0]; r.Target != "ARGS:redirect_to" || r.Severity != "CRITICAL" || r.Line != 73 {
		t.Errorf("930120 = %+v", r)
	}
	if r := a.Rules[1]; r.Severity != "EMERGENCY" || !r.Disruptive || r.Target != "" {
		t.Errorf("949110 = %+v", r)
	}
	// No section B: URI and host come from the message tags.
	b := txs[1]
	if b.URI != "/health" || b.Host != "192.0.2.10" || b.Status != 200 || b.Interrupted {
		t.Errorf("second = %+v", b)
	}
	if b.Rules[0].Target != "REQUEST_HEADERS:Host" || b.Rules[0].Severity != "WARNING" {
		t.Errorf("920350 = %+v", b.Rules[0])
	}
}

func TestJSONV2(t *testing.T) {
	txs, st := parseFileT(t, "v2.json")
	if len(txs) != 2 || st.Skipped != 0 {
		t.Fatalf("got %d transactions, stats %+v", len(txs), st)
	}
	a := txs[0]
	if a.Format != FormatJSONV2 || a.ClientIP != "203.0.113.30" || a.Host != "api.example.com" ||
		a.Method != "POST" || a.URI != "/api/v1/notes" || a.Status != 403 || !a.Interrupted {
		t.Errorf("first = %+v", a)
	}
	if got := ruleIDs(a); got != "941110,949110" {
		t.Errorf("rules = %s", got)
	}
	if a.Rules[0].Target != "ARGS:json.body" || a.InboundScore != 10 {
		t.Errorf("target %q score %d", a.Rules[0].Target, a.InboundScore)
	}
	b := txs[1]
	if b.Interrupted || b.Status != 200 || b.Host != "www.example.com" || b.Rules[0].Severity != "WARNING" {
		t.Errorf("second = %+v", b)
	}
}

func TestJSONV3(t *testing.T) {
	txs, st := parseFileT(t, "v3.json")
	if len(txs) != 2 {
		t.Fatalf("got %d transactions", len(txs))
	}
	// The truncated last record is skipped; the stray text line is a warning.
	if st.Skipped != 1 || len(st.Warnings) != 2 {
		t.Errorf("stats = %+v", st)
	}
	a := txs[0]
	if a.Format != FormatJSONV3 || a.ClientIP != "203.0.113.40" || a.Protocol != "HTTP/1.1" ||
		a.Path() != "/index.php" || a.Status != 403 || !a.Interrupted || a.InboundScore != 10 {
		t.Errorf("first = %+v", a)
	}
	if want := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC); !a.Time.Equal(want) {
		t.Errorf("time = %v", a.Time)
	}
	if r := a.Rules[0]; r.ID != "930110" || r.Target != "ARGS:page" || r.Line != 57 || r.Severity != "CRITICAL" || len(r.Tags) != 3 {
		t.Errorf("930110 = %+v", r)
	}
	b := txs[1]
	if b.ID != "179837401012" || b.ClientPort != 44200 || b.Protocol != "HTTP/2.0" || !b.DetectionOnly || b.Interrupted {
		t.Errorf("second = %+v", b)
	}
	if b.Rules[0].ID != "949110" || b.Rules[0].Line != 222 {
		t.Errorf("numeric fields = %+v", b.Rules[0])
	}
}

func TestConcurrentTree(t *testing.T) {
	txs, st := parseFileT(t, "concurrent")
	if len(txs) != 2 || st.Files != 2 {
		t.Fatalf("got %d transactions from %d files", len(txs), st.Files)
	}
	for _, tx := range txs {
		if tx.Path() != "/account/profile" || len(tx.Rules) != 1 || tx.Rules[0].Target != "ARGS:bio" {
			t.Errorf("%s: %+v", tx.Source, tx)
		}
	}
	if txs[0].Format != FormatNativeV3 || txs[1].Format != FormatJSONV3 {
		t.Errorf("formats = %s, %s", txs[0].Format, txs[1].Format)
	}
}

func TestTruncatedAndOrphanSections(t *testing.T) {
	txs, st := parseFileT(t, "truncated.log")
	if len(txs) != 2 {
		t.Fatalf("got %d transactions", len(txs))
	}
	for _, tx := range txs {
		if !tx.Partial {
			t.Errorf("%s should be partial", tx.ID)
		}
	}
	if txs[0].URI != "/first" || txs[1].URI != "/second" {
		t.Errorf("uris = %s %s", txs[0].URI, txs[1].URI)
	}
	if st.Skipped != 1 {
		t.Errorf("skipped = %d", st.Skipped)
	}
}

func TestGzipAndStdin(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "v2-serial.log"))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	n := 0
	st, err := ParsePath("-", &buf, Options{}, func(*Transaction) error { n++; return nil })
	if err != nil || n != 2 || st.Transactions != 2 {
		t.Fatalf("n=%d st=%+v err=%v", n, st, err)
	}
}

func TestHandlerErrorStopsDirectoryWalk(t *testing.T) {
	stop := errors.New("stop")
	n := 0
	_, err := ParsePath(filepath.Join("testdata", "concurrent"), nil, Options{}, func(*Transaction) error {
		n++
		return stop
	})
	if !errors.Is(err, stop) || n != 1 {
		t.Fatalf("err=%v n=%d", err, n)
	}
}

func TestLimits(t *testing.T) {
	long := strings.Repeat("x", 5000)
	in := "--abcd1234-A--\n[27/Dec/2026:10:00:00 +0000] L1 203.0.113.9 1 192.0.2.10 80\n--abcd1234-B--\nGET /" + long +
		" HTTP/1.1\nHost: www.example.com\n\n--abcd1234-H--\nMessage: Warning. x [id \"1\"] [msg \"" + long + "\"]\n--abcd1234-Z--\n"
	var got []*Transaction
	st, err := Parse(strings.NewReader(in), "mem", Options{MaxLineBytes: 1000, MaxRecordBytes: 1500},
		func(tx *Transaction) error { got = append(got, tx); return nil })
	if err != nil || len(got) != 1 {
		t.Fatalf("err=%v got=%d", err, len(got))
	}
	if len(got[0].URI) > 1000 {
		t.Errorf("line not truncated: %d", len(got[0].URI))
	}
	if len(st.Warnings) == 0 {
		t.Errorf("expected a size warning")
	}

	big := `{"transaction":{"client_ip":"203.0.113.1","pad":"` + long + `"}}` + "\n" +
		`{"transaction":{"client_ip":"203.0.113.2","request":{"uri":"/ok"}}}` + "\n"
	got = nil
	st, err = Parse(strings.NewReader(big), "mem", Options{MaxRecordBytes: 1000},
		func(tx *Transaction) error { got = append(got, tx); return nil })
	if err != nil || len(got) != 1 || got[0].ClientIP != "203.0.113.2" || st.Skipped != 1 {
		t.Fatalf("err=%v got=%d st=%+v", err, len(got), st)
	}
}

func TestNotAnAuditLog(t *testing.T) {
	st, err := Parse(strings.NewReader("hello\nworld\n"), "mem", Options{}, func(*Transaction) error { return nil })
	if err != nil || st.Transactions != 0 || len(st.Warnings) != 1 {
		t.Fatalf("st=%+v err=%v", st, err)
	}
}

func TestRequestPathAndAnonymize(t *testing.T) {
	cases := map[string]string{
		"/a/b?c=d":                     "/a/b",
		"/a#frag":                      "/a",
		"":                             "/",
		"http://www.example.com/x?y":   "/x",
		"https://www.example.com":      "/",
		"/q?redirect=http://evil.test": "/q",
	}
	for in, want := range cases {
		if got := RequestPath(in); got != want {
			t.Errorf("RequestPath(%q) = %q, want %q", in, got, want)
		}
	}
	anon := map[string]string{
		"203.0.113.77":          "203.0.113.0",
		"2001:db8:1234:5678::1": "2001:db8:1234::",
		"::ffff:198.51.100.9":   "198.51.100.0",
		"not-an-ip":             "not-an-ip",
	}
	for in, want := range anon {
		if got := AnonymizeIP(in); got != want {
			t.Errorf("AnonymizeIP(%q) = %q, want %q", in, got, want)
		}
	}
}
