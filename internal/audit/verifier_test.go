package audit

import (
	"context"
	"strings"
	"testing"

	"github.com/lxcxjxhx/hos-ls/internal/domain"
	"github.com/lxcxjxhx/hos-ls/internal/provider"
)

func TestParseVerdictValidAndFenced(t *testing.T) {
	lines := []string{"line1", "password = \"secret\""}
	raw := `{"status":"confirmed","confidence":0.9,"reason":"literal secret","evidence_line":2,"evidence_snippet":"password = \"secret\""}`
	verdict, err := parseVerdict(raw, lines)
	if err != nil || verdict.Status != domain.StatusConfirmed || verdict.EvidenceLine != 2 {
		t.Fatalf("unexpected verdict: %+v err=%v", verdict, err)
	}
	fenced := "```json\n" + raw + "\n```"
	if _, err := parseVerdict(fenced, lines); err != nil {
		t.Fatalf("fenced JSON should parse: %v", err)
	}
}

func TestParseVerdictRejectsInvalidSchemaAndCitations(t *testing.T) {
	lines := []string{"line1", "password = \"secret\""}
	cases := []struct {
		name string
		raw  string
	}{
		{"bad json", "not json"},
		{"unknown field", `{"status":"confirmed","confidence":0.9,"reason":"x","evidence_line":2,"evidence_snippet":"password = \"secret\"","extra":1}`},
		{"bad status", `{"status":"not_run","confidence":0.9,"reason":"x","evidence_line":2,"evidence_snippet":"password = \"secret\""}`},
		{"bad confidence", `{"status":"confirmed","confidence":1.2,"reason":"x","evidence_line":2,"evidence_snippet":"password = \"secret\""}`},
		{"empty reason", `{"status":"confirmed","confidence":0.9,"reason":"","evidence_line":2,"evidence_snippet":"password = \"secret\""}`},
		{"line out of range", `{"status":"confirmed","confidence":0.9,"reason":"x","evidence_line":99,"evidence_snippet":"password = \"secret\""}`},
		{"snippet mismatch", `{"status":"confirmed","confidence":0.9,"reason":"x","evidence_line":2,"evidence_snippet":"wrong line"}`},
		{"trailing", `{"status":"confirmed","confidence":0.9,"reason":"x","evidence_line":2,"evidence_snippet":"password = \"secret\""} extra`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseVerdict(tc.raw, lines); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestVerifierUsesFreshContextMessages(t *testing.T) {
	finding := baselineFinding(2, "password = \"secret\"")
	lines := []string{"line1", "password = \"secret\""}
	var got provider.Request
	verifier := Verifier{Provider: provider.FuncProvider(func(_ context.Context, req provider.Request) (provider.Response, error) {
		got = req
		return provider.Response{
			Content: `{"status":"rejected","confidence":0.8,"reason":"false positive","evidence_line":2,"evidence_snippet":"password = \"secret\""}`,
			Usage:   provider.Usage{TotalTokens: 12},
		}, nil
	})}
	verdict, usage, err := verifier.Verify(context.Background(), VerifyRequest{
		Finding: finding, File: "app.py", Lines: lines, Model: "mock", MaxTokens: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	if verdict.Status != domain.StatusRejected || usage.TotalTokens != 12 {
		t.Fatalf("unexpected verdict/usage: %+v %+v", verdict, usage)
	}
	if len(got.Messages) != 2 || !strings.Contains(got.Messages[0].Content, "independent security verifier") {
		t.Fatalf("unexpected verifier messages: %+v", got.Messages)
	}
	if len(got.Messages) != 2 || strings.Contains(strings.Join([]string{got.Messages[0].Content, got.Messages[1].Content}, "\n"), "previous conversation") {
		t.Fatal("verifier must not reuse prior conversation")
	}
}
