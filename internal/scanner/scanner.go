// Package scanner handles deterministic file discovery and static rule scans.
package scanner

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/deps"
	"github.com/lxcxjxhx/hos-ls/internal/domain"
	"github.com/lxcxjxhx/hos-ls/internal/rules"
)

type File struct {
	Path string
	Rel  string
}

func Discover(target string, cfg config.ScanConfig) ([]File, error) {
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(absTarget)
	if err != nil {
		return nil, fmt.Errorf("target %s: %w", target, err)
	}
	files := make([]File, 0)
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("target %s is a symlink; symlink targets are not followed", target)
	}
	if !info.IsDir() {
		rel := filepath.ToSlash(filepath.Base(absTarget))
		if info.Mode().IsRegular() && allowedFile(rel, info.Size(), cfg) {
			files = append(files, File{Path: absTarget, Rel: rel})
		}
		return files, nil
	}

	root := absTarget
	err = filepath.WalkDir(root, func(current string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relOS, err := filepath.Rel(root, current)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(relOS)
		if rel == "." {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			if excluded(rel, cfg.ExcludePatterns) {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || !allowedFile(rel, entrySize(entry), cfg) {
			return nil
		}
		files = append(files, File{Path: current, Rel: rel})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Rel < files[j].Rel })
	return files, nil
}

func entrySize(entry os.DirEntry) int64 {
	info, err := entry.Info()
	if err != nil {
		return -1
	}
	return info.Size()
}

func allowedFile(rel string, size int64, cfg config.ScanConfig) bool {
	if size < 0 || size > cfg.MaxFileSizeBytes {
		return false
	}
	if excluded(rel, cfg.ExcludePatterns) {
		return false
	}
	if len(cfg.IncludePatterns) == 0 {
		return true
	}
	for _, pattern := range cfg.IncludePatterns {
		if matchPattern(rel, pattern) {
			return true
		}
	}
	return false
}

func excluded(rel string, patterns []string) bool {
	for _, pattern := range patterns {
		if matchPattern(rel, pattern) {
			return true
		}
	}
	return false
}

func matchPattern(rel, pattern string) bool {
	rel = strings.TrimPrefix(filepath.ToSlash(rel), "./")
	pattern = strings.TrimPrefix(filepath.ToSlash(pattern), "./")
	if strings.HasSuffix(pattern, "/**") {
		prefix := strings.TrimSuffix(pattern, "/**")
		return rel == prefix || strings.HasPrefix(rel, prefix+"/")
	}
	if !strings.Contains(pattern, "/") {
		matched, err := path.Match(pattern, path.Base(rel))
		return err == nil && matched
	}
	matched, err := path.Match(pattern, rel)
	return err == nil && matched
}

// Scan runs deterministic discovery and built-in rules against target.
func Scan(target string, cfg config.ScanConfig) (domain.ScanResult, error) {
	started := time.Now().UTC()
	files, err := Discover(target, cfg)
	if err != nil {
		return domain.ScanResult{}, err
	}
	findings := make([]domain.Finding, 0)
	for _, file := range files {
		content, err := os.ReadFile(file.Path)
		if err != nil {
			return domain.ScanResult{}, fmt.Errorf("read %s: %w", file.Rel, err)
		}
		if bytes.IndexByte(content, 0) >= 0 {
			continue
		}
		findings = append(findings, rules.Scan(file.Rel, string(content))...)
	}
	dependencyFindings, err := deps.Scan(target, cfg)
	if err != nil {
		return domain.ScanResult{}, err
	}
	findings = append(findings, dependencyFindings...)
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Location.File != findings[j].Location.File {
			return findings[i].Location.File < findings[j].Location.File
		}
		if findings[i].Location.Line != findings[j].Location.Line {
			return findings[i].Location.Line < findings[j].Location.Line
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		return findings[i].ID < findings[j].ID
	})
	finished := time.Now().UTC()
	return domain.ScanResult{
		SchemaVersion: domain.SchemaVersion,
		Target:        target,
		Status:        "completed",
		Findings:      findings,
		Summary:       Summarize(findings),
		StartedAt:     started.Format(time.RFC3339Nano),
		FinishedAt:    finished.Format(time.RFC3339Nano),
		DurationMS:    finished.Sub(started).Milliseconds(),
	}, nil
}

func Summarize(findings []domain.Finding) map[string]int {
	summary := map[string]int{
		"total":    len(findings),
		"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
		"confirmed": 0, "needs_validation": 0, "rejected": 0, "not_run": 0,
	}
	for _, finding := range findings {
		summary[string(finding.Severity)]++
		summary[string(finding.Status)]++
	}
	return summary
}
