// Package deps implements a small dependency-manifest check for v1:
// requirements.txt and package.json typosquat, deprecated-package and
// unpinned-version detection. It is heuristic and marks findings needs_validation.
package deps

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/domain"
)

var (
	pythonCommon = map[string]bool{
		"requests": true, "flask": true, "django": true, "numpy": true, "pandas": true,
		"pyyaml": true, "urllib3": true, "pytest": true, "click": true, "jinja2": true,
		"sqlalchemy": true, "boto3": true, "fastapi": true, "uvicorn": true, "pydantic": true,
		"setuptools": true, "pip": true, "scipy": true, "matplotlib": true,
	}
	pythonDeprecated = map[string]string{
		"pycrypto": "use pycryptodome", "nose": "unmaintained; use pytest",
		"django-nose": "unmaintained", "fabric": "use fabric2/fabric3",
	}
	npmCommon = map[string]bool{
		"express": true, "react": true, "lodash": true, "axios": true, "typescript": true,
		"webpack": true, "jest": true, "eslint": true, "next": true, "vue": true,
		"request": true, "bower": true, "tslint": true, "gulp-util": true,
	}
	npmDeprecated = map[string]string{
		"request": "deprecated; use fetch/axios", "tslint": "deprecated; use eslint",
		"bower": "deprecated", "gulp-util": "deprecated",
	}
)

var requirementName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$`)

type manifest struct {
	rel  string
	path string
}

func discover(target string, cfg config.ScanConfig) ([]manifest, error) {
	abs, err := filepath.Abs(target)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil
	}
	if !info.IsDir() {
		name := filepath.Base(abs)
		if name != "requirements.txt" && name != "package.json" {
			return nil, nil
		}
		if info.Size() > cfg.MaxFileSizeBytes {
			return nil, nil
		}
		return []manifest{{rel: filepath.ToSlash(name), path: abs}}, nil
	}
	out := make([]manifest, 0)
	err = filepath.WalkDir(abs, func(current string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		name := entry.Name()
		if entry.IsDir() {
			switch name {
			case ".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build":
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || (name != "requirements.txt" && name != "package.json") {
			return nil
		}
		info, err := entry.Info()
		if err != nil || info.Size() > cfg.MaxFileSizeBytes {
			return nil
		}
		rel, err := filepath.Rel(abs, current)
		if err != nil {
			return err
		}
		out = append(out, manifest{rel: filepath.ToSlash(rel), path: current})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].rel < out[j].rel })
	return out, nil
}

// Scan checks dependency manifests under target.
func Scan(target string, cfg config.ScanConfig) ([]domain.Finding, error) {
	manifests, err := discover(target, cfg)
	if err != nil {
		return nil, err
	}
	findings := make([]domain.Finding, 0)
	for _, item := range manifests {
		data, err := os.ReadFile(item.path)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", item.rel, err)
		}
		if strings.HasSuffix(item.rel, "requirements.txt") {
			findings = append(findings, scanRequirements(item.rel, string(data))...)
		} else if strings.HasSuffix(item.rel, "package.json") {
			findings = append(findings, scanPackageJSON(item.rel, data)...)
		}
	}
	return findings, nil
}

func scanRequirements(rel, content string) []domain.Finding {
	out := make([]domain.Finding, 0)
	for index, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if idx := strings.Index(line, ";"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		match := requirementName.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		name := strings.ToLower(strings.ReplaceAll(match[1], "_", "-"))
		spec := strings.TrimSpace(match[2])
		out = append(out, checkPackage("PyPI", name, spec, rel, index+1, strings.TrimSpace(raw))...)
	}
	return out
}

func scanPackageJSON(rel string, data []byte) []domain.Finding {
	var parsed struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil
	}
	lines := strings.Split(string(data), "\n")
	names := make([]string, 0, len(parsed.Dependencies)+len(parsed.DevDependencies))
	for name := range parsed.Dependencies {
		names = append(names, name)
	}
	for name := range parsed.DevDependencies {
		if _, exists := parsed.Dependencies[name]; !exists {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out := make([]domain.Finding, 0)
	for _, name := range names {
		version := parsed.Dependencies[name]
		if version == "" {
			version = parsed.DevDependencies[name]
		}
		lineNo := 1
		for i, line := range lines {
			if strings.Contains(line, `"`+name+`"`) && strings.Contains(line, ":") {
				lineNo = i + 1
				break
			}
		}
		snippet := strings.TrimSpace(lines[lineNo-1])
		out = append(out, checkPackage("npm", strings.ToLower(name), strings.TrimSpace(version), rel, lineNo, snippet)...)
	}
	return out
}

func checkPackage(ecosystem, name, spec, rel string, lineNo int, snippet string) []domain.Finding {
	out := make([]domain.Finding, 0)
	common := pythonCommon
	deprecated := pythonDeprecated
	if ecosystem == "npm" {
		common = npmCommon
		deprecated = npmDeprecated
	}
	if !common[name] {
		best := ""
		for candidate := range common {
			if len(candidate) >= 5 && len(name) >= 5 && (levenshtein(name, candidate) == 1 || isAdjacentTransposition(name, candidate)) {
				if best == "" || candidate < best {
					best = candidate
				}
			}
		}
		if best != "" {
			out = append(out, depFinding(ecosystem, "HOSDEP001", "Possible typosquat dependency", domain.SeverityHigh, 0.6,
				rel, lineNo, snippet, fmt.Sprintf("dependency %q is one edit away from common package %q", name, best),
				"Verify the package name before installing; use the intended package.", name, spec))
		}
	}
	if replacement, ok := deprecated[name]; ok {
		out = append(out, depFinding(ecosystem, "HOSDEP002", "Deprecated dependency", domain.SeverityMedium, 0.8,
			rel, lineNo, snippet, fmt.Sprintf("dependency %q is deprecated: %s", name, replacement),
			"Replace the deprecated package with a maintained alternative.", name, spec))
	}
	if strings.TrimSpace(spec) == "" || spec == "*" || strings.EqualFold(spec, "latest") {
		out = append(out, depFinding(ecosystem, "HOSDEP003", "Unpinned dependency version", domain.SeverityMedium, 0.7,
			rel, lineNo, snippet, fmt.Sprintf("dependency %q has an unpinned version range %q", name, spec),
			"Pin a reviewed version or range and update it deliberately.", name, spec))
	}
	return out
}

func depFinding(ecosystem, ruleID, title string, severity domain.Severity, confidence float64,
	rel string, line int, snippet, reason, recommendation, name, version string) domain.Finding {
	sum := sha1.Sum([]byte(fmt.Sprintf("%s|%s|%s|%d|%s", ruleID, ecosystem, name, line, reason)))
	evidence := domain.Evidence{
		Type: "dependency_manifest", Location: fmt.Sprintf("%s:%d", rel, line),
		Reason: reason, Snippet: snippet, Source: "dependency_catalog", Confidence: confidence,
	}
	finding := domain.Finding{
		ID:     fmt.Sprintf("f-%s-%s", strings.ToLower(ruleID), hex.EncodeToString(sum[:4])),
		RuleID: ruleID, Title: title, Description: reason, Severity: severity,
		Status: domain.StatusNeedsValidation, Confidence: confidence,
		Location: domain.Location{File: rel, Line: line}, Evidence: []domain.Evidence{evidence},
		Recommendation: recommendation,
		Metadata:       map[string]any{"source": "dependency_catalog", "ecosystem": ecosystem, "name": name, "version": version},
	}
	if finding.Validate() == nil {
		return finding
	}
	return domain.Finding{}
}

func levenshtein(a, b string) int {
	if a == b {
		return 0
	}
	if len(a) == 0 {
		return len(b)
	}
	if len(b) == 0 {
		return len(a)
	}
	prev := make([]int, len(b)+1)
	curr := make([]int, len(b)+1)
	for j := 0; j <= len(b); j++ {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		curr[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			curr[j] = min(prev[j]+1, min(curr[j-1]+1, prev[j-1]+cost))
		}
		prev, curr = curr, prev
	}
	return prev[len(b)]
}

func isAdjacentTransposition(a, b string) bool {
	if len(a) != len(b) || a == b {
		return false
	}
	first := -1
	for i := 0; i < len(a); i++ {
		if a[i] != b[i] {
			first = i
			break
		}
	}
	if first < 0 || first+1 >= len(a) {
		return false
	}
	if a[first] != b[first+1] || a[first+1] != b[first] {
		return false
	}
	return a[first+2:] == b[first+2:]
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
