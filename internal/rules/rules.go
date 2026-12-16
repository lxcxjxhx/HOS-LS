// Package rules implements deterministic, RE2-compatible built-in checks.
package rules

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/lxcxjxhx/hos-ls/internal/domain"
)

type compiledPattern struct {
	re      *regexp.Regexp
	message string
}

type Rule struct {
	ID             string
	Title          string
	Description    string
	Severity       domain.Severity
	Confidence     float64
	Recommendation string
	Patterns       []compiledPattern
}

func (r Rule) Check(relPath, content string) []domain.Finding {
	lines := strings.Split(content, "\n")
	findings := make([]domain.Finding, 0)
	for lineIndex, line := range lines {
		for _, pattern := range r.Patterns {
			if !pattern.re.MatchString(line) {
				continue
			}
			lineNo := lineIndex + 1
			snippet := strings.TrimSpace(line)
			evidence := domain.Evidence{
				Type:       "code_line",
				Location:   fmt.Sprintf("%s:%d", relPath, lineNo),
				Reason:     pattern.message,
				Snippet:    snippet,
				Source:     "builtin_rule",
				Confidence: r.Confidence,
			}
			finding := domain.Finding{
				ID:             stableID(r.ID, relPath, lineNo, snippet),
				RuleID:         r.ID,
				Title:          r.Title,
				Description:    pattern.message,
				Severity:       r.Severity,
				Status:         domain.StatusConfirmed,
				Confidence:     r.Confidence,
				Location:       domain.Location{File: relPath, Line: lineNo},
				Evidence:       []domain.Evidence{evidence},
				Recommendation: r.Recommendation,
				Metadata:       map[string]any{"source": "builtin_rule"},
			}
			if err := finding.Validate(); err == nil {
				findings = append(findings, finding)
			}
		}
	}
	return findings
}

func stableID(ruleID, relPath string, line int, snippet string) string {
	sum := sha1.Sum([]byte(fmt.Sprintf("%s|%s|%d|%s", ruleID, relPath, line, snippet)))
	return fmt.Sprintf("f-%s-%s", strings.ToLower(ruleID), hex.EncodeToString(sum[:4]))
}

func mustRule(id, title string, severity domain.Severity, confidence float64, recommendation string, patterns [][2]string) Rule {
	compiled := make([]compiledPattern, 0, len(patterns))
	for _, item := range patterns {
		compiled = append(compiled, compiledPattern{
			re:      regexp.MustCompile(item[0]),
			message: item[1],
		})
	}
	return Rule{
		ID:             id,
		Title:          title,
		Description:    title,
		Severity:       severity,
		Confidence:     confidence,
		Recommendation: recommendation,
		Patterns:       compiled,
	}
}

var builtinRules = []Rule{
	mustRule("HOS001", "SQL injection", domain.SeverityCritical, 0.8,
		"Use parameterized queries or ORM bindings instead of string-built SQL.",
		[][2]string{
			{`(?i)\b(?:select|insert|update|delete)\b.*["']\s*\+`, "SQL query built with string concatenation"},
			{`(?i)\b(?:cursor|db|conn|connection)\.execute\s*\(\s*f["']`, "SQL execute called with an f-string"},
			{`(?i)\.raw\s*\(\s*(?:f["']|.*\+|.*\.format)`, "ORM raw SQL built from dynamic input"},
			{`(?i)\.execute\s*\([^)]*\.format\s*\(`, "SQL built with str.format"},
			{`(?i)["']\s*%\s*[A-Za-z_]\w*`, "SQL built with % string interpolation"},
		}),
	mustRule("HOS002", "Command injection", domain.SeverityCritical, 0.8,
		"Use argument arrays and shell=False; validate user-controlled arguments.",
		[][2]string{
			{`(?i)\bos\.system\s*\(\s*(?:f["']|.*\+\s*\w+)`, "os.system called with dynamic input"},
			{`(?i)\bos\.popen\s*\(\s*(?:f["']|.*\+\s*\w+)`, "os.popen called with dynamic input"},
			{`(?i)\bsubprocess\.(?:call|run|Popen)\s*\([^)]*shell\s*=\s*True`, "subprocess called with shell=True"},
			{`(?i)\beval\s*\(\s*[A-Za-z_]\w*`, "eval called on a variable"},
			{`(?i)\bexec\s*\(\s*[A-Za-z_]\w*`, "exec called on a variable"},
		}),
	mustRule("HOS003", "Cross-site scripting (XSS)", domain.SeverityHigh, 0.75,
		"Use contextual output escaping; avoid rendering raw user input as HTML.",
		[][2]string{
			{`(?i)\binnerHTML\s*=`, "innerHTML assigned from dynamic content"},
			{`(?i)\bdocument\.write\s*\(`, "document.write called"},
			{`(?i)\bmark_safe\s*\(`, "mark_safe called on content"},
			{`(?i)\bMarkup\s*\(`, "Markup wrapper applied to content"},
			{`(?i)\brender_template_string\s*\(\s*[A-Za-z_]\w*`, "render_template_string called with a variable template"},
			{`(?i)\|\s*safe\b`, "template value marked safe"},
		}),
	mustRule("HOS004", "Hardcoded credentials", domain.SeverityHigh, 0.85,
		"Move secrets to environment variables or a secret manager; rotate exposed values.",
		[][2]string{
			{`(?i)\b(?:password|passwd|api[_-]?key|secret|token|access[_-]?key)\s*[:=]\s*["'][^"']{4,}["']`, "Hardcoded credential literal"},
		}),
}

// Builtin returns the built-in rule set in deterministic order.
func Builtin() []Rule {
	out := make([]Rule, len(builtinRules))
	copy(out, builtinRules)
	return out
}

// Scan runs all built-in rules over a file's content and returns findings in
// line/rule order.
func Scan(relPath, content string) []domain.Finding {
	findings := make([]domain.Finding, 0)
	for _, rule := range builtinRules {
		findings = append(findings, rule.Check(relPath, content)...)
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Location.Line != findings[j].Location.Line {
			return findings[i].Location.Line < findings[j].Location.Line
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		return findings[i].ID < findings[j].ID
	})
	return findings
}
