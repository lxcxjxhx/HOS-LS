package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/lxcxjxhx/hos-ls/internal/domain"
	"github.com/lxcxjxhx/hos-ls/internal/provider"
)

type Verdict struct {
	Status          domain.FindingStatus `json:"status"`
	Confidence      float64              `json:"confidence"`
	Reason          string               `json:"reason"`
	EvidenceLine    int                  `json:"evidence_line"`
	EvidenceSnippet string               `json:"evidence_snippet"`
	Recommendation  string               `json:"recommendation,omitempty"`
}

type VerifyRequest struct {
	Finding     domain.Finding
	File        string
	Lines       []string
	Model       string
	MaxTokens   int
	Temperature float64
}

type Verifier struct {
	Provider provider.Provider
}

func (v Verifier) Verify(ctx context.Context, req VerifyRequest) (Verdict, provider.Usage, error) {
	if v.Provider == nil {
		return Verdict{}, provider.Usage{}, fmt.Errorf("verifier requires a provider")
	}
	messages := buildVerifierMessages(req)
	response, err := v.Provider.Complete(ctx, provider.Request{
		Model:       req.Model,
		Messages:    messages,
		MaxTokens:   req.MaxTokens,
		Temperature: req.Temperature,
	})
	if err != nil {
		return Verdict{}, provider.Usage{}, err
	}
	verdict, err := parseVerdict(response.Content, req.Lines)
	if err != nil {
		return Verdict{}, response.Usage, err
	}
	return verdict, response.Usage, nil
}

func buildVerifierMessages(req VerifyRequest) []provider.Message {
	system := "You are an independent security verifier. Use only the supplied code and evidence; do not assume the candidate is valid. " +
		"Return exactly one JSON object with fields: status (confirmed|rejected|needs_validation), confidence (0..1), " +
		"reason (string), evidence_line (integer line number from the supplied window), evidence_snippet (the exact cited line), recommendation (optional string). " +
		"Do not include markdown or extra text."
	start := req.Finding.Location.Line - 4
	if start < 1 {
		start = 1
	}
	end := req.Finding.Location.Line + 4
	if end > len(req.Lines) {
		end = len(req.Lines)
	}
	var window strings.Builder
	for i := start; i <= end; i++ {
		line := strings.TrimRight(req.Lines[i-1], "\r")
		fmt.Fprintf(&window, "%d: %s\n", i, line)
	}
	evidenceText := ""
	if len(req.Finding.Evidence) > 0 {
		evidenceText = req.Finding.Evidence[0].Reason + " | " + req.Finding.Evidence[0].Snippet
	}
	user := fmt.Sprintf("File: %s\nRule: %s\nTitle: %s\nDescription: %s\nEvidence: %s\nCandidate line: %d\nCode window:\n%s",
		req.File, req.Finding.RuleID, req.Finding.Title, req.Finding.Description, evidenceText, req.Finding.Location.Line, window.String())
	return []provider.Message{{Role: "system", Content: system}, {Role: "user", Content: user}}
}

func parseVerdict(raw string, lines []string) (Verdict, error) {
	text := strings.TrimSpace(raw)
	if strings.HasPrefix(text, "```") {
		if idx := strings.Index(text, "\n"); idx >= 0 {
			text = text[idx+1:]
		}
		text = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(text), "```"))
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.DisallowUnknownFields()
	var verdict Verdict
	if err := decoder.Decode(&verdict); err != nil {
		return Verdict{}, fmt.Errorf("parse verifier JSON: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return Verdict{}, fmt.Errorf("verifier output has trailing content")
	}
	switch verdict.Status {
	case domain.StatusConfirmed, domain.StatusRejected, domain.StatusNeedsValidation:
	default:
		return Verdict{}, fmt.Errorf("invalid verifier status %q", verdict.Status)
	}
	if verdict.Confidence < 0 || verdict.Confidence > 1 {
		return Verdict{}, fmt.Errorf("verifier confidence must be within [0,1]")
	}
	if strings.TrimSpace(verdict.Reason) == "" {
		return Verdict{}, fmt.Errorf("verifier reason is required")
	}
	if verdict.EvidenceLine < 1 || verdict.EvidenceLine > len(lines) {
		return Verdict{}, fmt.Errorf("verifier evidence_line %d out of range", verdict.EvidenceLine)
	}
	if strings.TrimSpace(verdict.EvidenceSnippet) == "" {
		return Verdict{}, fmt.Errorf("verifier evidence_snippet is required")
	}
	actual := strings.TrimSpace(strings.TrimRight(lines[verdict.EvidenceLine-1], "\r"))
	if strings.TrimSpace(verdict.EvidenceSnippet) != actual {
		return Verdict{}, fmt.Errorf("verifier evidence_snippet does not match line %d", verdict.EvidenceLine)
	}
	return verdict, nil
}
