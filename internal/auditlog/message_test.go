package auditlog

import "testing"

func TestParseMessage(t *testing.T) {
	cases := []struct {
		name, in   string
		id, target string
		severity   string
		disruptive bool
		msg        string
	}{
		{
			name:     "v2 pattern match",
			in:       `Message: Warning. Pattern match "^[\d.:]+$" at REQUEST_HEADERS:Host. [file "/crs/REQUEST-920.conf"] [line "736"] [id "920350"] [msg "Host header is a numeric IP address"] [severity "WARNING"]`,
			id:       "920350",
			target:   "REQUEST_HEADERS:Host",
			severity: "WARNING",
			msg:      "Host header is a numeric IP address",
		},
		{
			name:       "v3 access denied",
			in:         "ModSecurity: Access denied with code 403 (phase 2). Matched \"Operator `Rx' with parameter `x' against variable `ARGS:id' (Value: `1' ) [id \"942100\"] [severity \"2\"] [msg \"SQLi\"]",
			id:         "942100",
			target:     "ARGS:id",
			severity:   "CRITICAL",
			disruptive: true,
			msg:        "SQLi",
		},
		{
			name:   "escaped quotes in values",
			in:     `Warning. x [id "1"] [msg "say \"hi\" \\ there"] [data "found within ARGS_NAMES:a.b: a.b"]`,
			id:     "1",
			target: "ARGS_NAMES:a.b",
			msg:    `say "hi" \ there`,
		},
		{
			name:   "file name with dots in v2 target",
			in:     `Warning. Matched phrase "x" at FILES:upload.tar.gz. [id "2"]`,
			id:     "2",
			target: "FILES:upload.tar.gz",
		},
		{
			name: "internal variables are not targets",
			in:   `Warning. Operator GE matched 5 at TX:anomaly_score. [id "949110"]`,
			id:   "949110",
		},
		{
			name: "brackets inside the description",
			in:   `Warning. Pattern match "[a-z]+ [x" at ARGS:q. [id "3"] [msg "m"]`,
			id:   "3", target: "ARGS:q", msg: "m",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, ok := ParseMessage(c.in)
			if !ok {
				t.Fatal("not parsed")
			}
			if m.ID != c.id || m.Target != c.target || m.Severity != c.severity || m.Disruptive != c.disruptive || m.Msg != c.msg {
				t.Errorf("got %+v", m)
			}
		})
	}
	if _, ok := ParseMessage("Audit log: Failed to lock global mutex"); ok {
		t.Error("message without id should be rejected")
	}
	if _, ok := ParseMessage(`Warning. [id "1`); ok {
		t.Error("unterminated tag should be rejected")
	}
}

func TestScores(t *testing.T) {
	tx := &Transaction{Rules: []RuleMatch{
		{ID: "980170", Msg: "Anomaly Scores: (Inbound Scores: blocking=7, detection=7, per_pl=7-0-0-0, threshold=5) - (Outbound Scores: blocking=4, detection=4, per_pl=4-0-0-0, threshold=4)"},
		{ID: "980140", Msg: "Outbound Anomaly Score Exceeded (score 6): individual paranoia level scores: 6, 0, 0, 0"},
	}}
	tx.finalize()
	if tx.InboundScore != 7 || tx.OutboundScore != 6 {
		t.Errorf("scores = %d/%d", tx.InboundScore, tx.OutboundScore)
	}
}

func TestNormalizeSeverity(t *testing.T) {
	for in, want := range map[string]string{"0": "EMERGENCY", "5": "NOTICE", "7": "DEBUG", "critical": "CRITICAL", "9": "9", "": ""} {
		if got := NormalizeSeverity(in); got != want {
			t.Errorf("NormalizeSeverity(%q) = %q, want %q", in, got, want)
		}
	}
}
