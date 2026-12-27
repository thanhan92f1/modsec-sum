package cli

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thanhan92f1/modsec-sum/internal/auditlog"
)

var now = time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)

func fixture(name string) string {
	return filepath.Join("..", "auditlog", "testdata", name)
}

func allFixtures() []string {
	return []string{fixture("v2-serial.log"), fixture("v3-serial.log"), fixture("v2.json"), fixture("v3.json"), fixture("concurrent")}
}

func runT(t *testing.T, stdin string, args ...string) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &env{stdin: strings.NewReader(stdin), stdout: &out, stderr: &errb, now: func() time.Time { return now }, version: "test"})
	return out.String(), errb.String(), code
}

func TestSummaryText(t *testing.T) {
	out, errOut, code := runT(t, "", append([]string{"--quiet"}, allFixtures()...)...)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	for _, want := range []string{"Summary", "transactions", "Top rules", "942110", "Top client IPs", "Top URIs", "/account/profile", "Hosts", "www.example.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// Scoring rules are hidden by default.
	if strings.Contains(out, "949110") {
		t.Errorf("scoring rule shown:\n%s", out)
	}
	if errOut != "" {
		t.Errorf("--quiet still printed: %s", errOut)
	}
}

func TestSummaryJSON(t *testing.T) {
	out, _, code := runT(t, "", append([]string{"summary", "--format", "json", "--quiet"}, allFixtures()...)...)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	var got struct {
		Summary struct {
			Transactions int `json:"transactions"`
			Blocked      int `json:"blocked"`
		} `json:"summary"`
		Input struct {
			Files   int `json:"files"`
			Skipped int `json:"skipped"`
		} `json:"input"`
		TopRules []struct {
			ID string `json:"id"`
		} `json:"top_rules"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// 2 + 2 + 2 + 2 + 2 transactions; blocked: v2 SQLi, v3 LFI, v2 JSON XSS, v3 JSON traversal.
	if got.Summary.Transactions != 10 || got.Summary.Blocked != 4 || got.Input.Files != 6 || got.Input.Skipped != 1 {
		t.Errorf("summary = %+v input = %+v", got.Summary, got.Input)
	}
	if len(got.TopRules) == 0 || got.TopRules[0].ID != "920350" {
		t.Errorf("top rules = %+v", got.TopRules)
	}
}

func TestWarningsAndStdin(t *testing.T) {
	_, errOut, code := runT(t, "", fixture("v3.json"))
	if code != 0 || !strings.Contains(errOut, "warning:") || !strings.Contains(errOut, "truncated") {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
	out, _, code := runT(t, `{"transaction":{"client_ip":"203.0.113.5","request":{"uri":"/x"},"messages":[{"message":"m","details":{"ruleId":"920350"}}]}}`,
		"rules", "--format", "csv", "-")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	recs, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || len(recs) != 2 || recs[0][0] != "rule" || recs[1][0] != "920350" {
		t.Errorf("csv = %q (%v)", recs, err)
	}
}

func TestFilters(t *testing.T) {
	cases := []struct {
		args []string
		want int
	}{
		{[]string{"--host", "www.example.com"}, 5},
		{[]string{"--host", "*.example.com"}, 9},
		{[]string{"--ip", "203.0.113.0/28"}, 1},
		{[]string{"--ip", "2001:db8::/32"}, 2},
		{[]string{"--ip", "203.0.113.50,203.0.113.51"}, 2},
		{[]string{"--rule", "942000-942999"}, 4},
		{[]string{"--rule", "930*"}, 2},
		{[]string{"--rule", "913100", "--rule", "941110"}, 2},
		{[]string{"--since", "2026-12-27T13:00:00Z"}, 4},
		{[]string{"--since", "2026-12-27", "--until", "2026-12-27 11:00"}, 2},
		{[]string{"--since", "1d"}, 10},
		{[]string{"--since", "1h"}, 0},
		{[]string{"--since", "36h"}, 10},
	}
	for _, c := range cases {
		args := append([]string{"summary", "--format", "json", "--quiet"}, c.args...)
		out, errOut, code := runT(t, "", append(args, allFixtures()...)...)
		if code != 0 {
			t.Errorf("%v: exit %d %s", c.args, code, errOut)
			continue
		}
		var got struct {
			Summary struct {
				Transactions int `json:"transactions"`
			} `json:"summary"`
		}
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		if got.Summary.Transactions != c.want {
			t.Errorf("%v: %d transactions, want %d", c.args, got.Summary.Transactions, c.want)
		}
	}
}

func TestAnonymize(t *testing.T) {
	out, _, _ := runT(t, "", "ips", "--anonymize", "--quiet", "--top", "0", fixture("v2-serial.log"), fixture("concurrent"))
	if strings.Contains(out, "203.0.113.10") || !strings.Contains(out, "203.0.113.0") || !strings.Contains(out, "2001:db8::") {
		t.Errorf("not anonymized:\n%s", out)
	}
}

func TestRulesUrisTimelineHosts(t *testing.T) {
	out, _, code := runT(t, "", append([]string{"rules", "--all-rules", "--top", "0", "--quiet"}, allFixtures()...)...)
	if code != 0 || !strings.Contains(out, "949110") || !strings.Contains(out, "980130") {
		t.Errorf("rules --all-rules:\n%s", out)
	}
	out, _, _ = runT(t, "", append([]string{"uris", "--rule", "942110", "--quiet"}, allFixtures()...)...)
	if !strings.Contains(out, "/account/profile") || !strings.Contains(out, "ARGS:bio") {
		t.Errorf("uris:\n%s", out)
	}
	out, _, _ = runT(t, "", append([]string{"timeline", "--bucket", "1h", "--quiet"}, allFixtures()...)...)
	if !strings.Contains(out, "2026-12-27T10:00:00Z") || !strings.Contains(out, "2026-12-27T14:00:00Z") || !strings.Contains(out, "#") {
		t.Errorf("timeline:\n%s", out)
	}
	out, _, _ = runT(t, "", append([]string{"hosts", "--format", "json", "--quiet"}, allFixtures()...)...)
	if !strings.Contains(out, `"host": "shop.example.com"`) {
		t.Errorf("hosts:\n%s", out)
	}
}

func TestFPAndExclusions(t *testing.T) {
	out, _, code := runT(t, "", append([]string{"fp", "--min-ips", "2", "--min-hits", "2", "--quiet"}, allFixtures()...)...)
	if code != 0 || !strings.Contains(out, "942110") || !strings.Contains(out, "/account/profile") {
		t.Errorf("fp:\n%s", out)
	}
	out, _, _ = runT(t, "", append([]string{"exclusions", "--min-ips", "2", "--min-hits", "2", "--quiet"}, allFixtures()...)...)
	for _, want := range []string{"DRAFT", `SecRule REQUEST_FILENAME "@streq /account/profile"`, "ctl:ruleRemoveTargetById=942110;ARGS:bio"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	out, _, _ = runT(t, "", append([]string{"exclusions", "--rule", "930120", "--uri", "/wp-*", "--global", "--quiet"}, allFixtures()...)...)
	if !strings.Contains(out, `SecRuleUpdateTargetById 930120 "!ARGS:redirect_to"`) {
		t.Errorf("global:\n%s", out)
	}
	out, _, _ = runT(t, "", append([]string{"exclusions", "--format", "json", "--rule", "941110", "--quiet"}, allFixtures()...)...)
	var got struct {
		Draft bool `json:"draft"`
		Items []struct {
			RuleID  string   `json:"rule_id"`
			Targets []string `json:"targets"`
		} `json:"items"`
		Config string `json:"config"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !got.Draft || len(got.Items) != 1 || got.Items[0].Targets[0] != "ARGS:json.body" || !strings.Contains(got.Config, "/api/v1/notes") {
		t.Errorf("json = %+v", got)
	}
}

func TestUsageAndErrors(t *testing.T) {
	if out, _, code := runT(t, "", "--help"); code != 0 || !strings.Contains(out, "Commands:") {
		t.Errorf("help: %d", code)
	}
	if out, _, code := runT(t, "", "version"); code != 0 || out != "modsec-sum test\n" {
		t.Errorf("version: %q", out)
	}
	if _, _, code := runT(t, "", "rules", "-h"); code != 0 {
		t.Errorf("rules -h: %d", code)
	}
	for _, args := range [][]string{
		{"--format", "xml"},
		{"--bogus"},
		{"--since", "yesterday"},
		{"--ip", "not-an-ip"},
		{"--rule", "9-1"},
		{"timeline", "--bucket", "0s"},
		{"--top", "-1"},
	} {
		if _, _, code := runT(t, "", append(args, fixture("v2.json"))...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	_, errOut, code := runT(t, "", fixture("does-not-exist.log"))
	if code != 1 || !strings.Contains(errOut, "does-not-exist.log") {
		t.Errorf("missing file: %d %q", code, errOut)
	}
}

func TestInterleavedFlags(t *testing.T) {
	out, _, code := runT(t, "", "rules", fixture("v2-serial.log"), "--format", "csv", "--", fixture("v3-serial.log"))
	if code != 0 || !strings.HasPrefix(out, "rule,hits") || !strings.Contains(out, "930120") || !strings.Contains(out, "942100") {
		t.Errorf("exit %d:\n%s", code, out)
	}
}

func TestFilterUnits(t *testing.T) {
	f, err := newFilter(&options{ips: listFlag{"::ffff:203.0.113.9"}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if !f.match(&auditlog.Transaction{ClientIP: "203.0.113.9"}) || f.match(&auditlog.Transaction{ClientIP: "203.0.113.8"}) {
		t.Error("mapped address filter")
	}
	if d, err := parseDuration("7d"); err != nil || d != 7*24*time.Hour {
		t.Errorf("7d = %v %v", d, err)
	}
	if _, err := parseDuration("-1h"); err == nil {
		t.Error("negative duration accepted")
	}
	var l listFlag
	_ = l.Set("a, b,,c")
	if l.String() != "a,b,c" {
		t.Errorf("listFlag = %q", l.String())
	}
}

// TestReadmeExclusionExample keeps the README example in sync with the code.
func TestReadmeExclusionExample(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	out, _, code := runT(t, "", "exclusions", "--min-ips", "2", "--min-hits", "2", "--quiet", fixture("concurrent"))
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(strings.ReplaceAll(string(readme), "\r\n", "\n"), "```\n"+out+"```\n") {
		t.Errorf("README example is out of date; current output:\n%s", out)
	}
}
