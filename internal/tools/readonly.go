// Package tools registers the read-only file/search tools exposed to workflows
// and (later) MCP. Every path is resolved against the configured allowed roots.
package tools

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/lxcxjxhx/hos-ls/internal/config"
	"github.com/lxcxjxhx/hos-ls/internal/harness"
	"github.com/lxcxjxhx/hos-ls/internal/scanner"
)

const (
	maxReadBytes   = 1 << 20
	maxReadLines   = 400
	maxGrepResults = 500
)

type listEntry struct {
	Name  string `json:"name"`
	IsDir bool   `json:"is_dir"`
	Size  int64  `json:"size,omitempty"`
}

type grepMatch struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Text string `json:"text,omitempty"`
}

func objectSchema(properties map[string]any, required ...string) map[string]any {
	req := make([]any, 0, len(required))
	for _, item := range required {
		req = append(req, item)
	}
	return map[string]any{
		"type":                 "object",
		"properties":           properties,
		"required":             req,
		"additionalProperties": false,
	}
}

// RegisterReadOnly registers fs_list, fs_read and grep on reg.
func RegisterReadOnly(reg *harness.Registry, scanCfg config.ScanConfig, allowedRoots []string) error {
	if err := reg.Register(harness.ToolSpec{
		Name:        "fs_list",
		Description: "List entries of a directory inside allowed roots (read-only).",
		InputSchema: objectSchema(map[string]any{
			"path": map[string]any{"type": "string", "description": "directory path"},
		}, "path"),
		Handler: func(_ context.Context, args map[string]any) (any, error) {
			target, err := resolve(args, allowedRoots, "path")
			if err != nil {
				return nil, err
			}
			entries, err := os.ReadDir(target)
			if err != nil {
				return nil, err
			}
			out := make([]listEntry, 0, len(entries))
			for _, entry := range entries {
				info, _ := entry.Info()
				item := listEntry{Name: entry.Name(), IsDir: entry.IsDir()}
				if info != nil {
					item.Size = info.Size()
				}
				out = append(out, item)
			}
			sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
			return map[string]any{"path": target, "entries": out}, nil
		},
	}); err != nil {
		return err
	}

	if err := reg.Register(harness.ToolSpec{
		Name:        "fs_read",
		Description: "Read a line range of a text file inside allowed roots (read-only, bounded).",
		InputSchema: objectSchema(map[string]any{
			"path":       map[string]any{"type": "string"},
			"start_line": map[string]any{"type": "integer"},
			"end_line":   map[string]any{"type": "integer"},
		}, "path"),
		Handler: func(_ context.Context, args map[string]any) (any, error) {
			target, err := resolve(args, allowedRoots, "path")
			if err != nil {
				return nil, err
			}
			info, err := os.Lstat(target)
			if err != nil {
				return nil, err
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return nil, fmt.Errorf("fs_read requires a regular non-symlink file")
			}
			if info.Size() > maxReadBytes {
				return nil, fmt.Errorf("file exceeds read limit (%d bytes)", maxReadBytes)
			}
			data, err := os.ReadFile(target)
			if err != nil {
				return nil, err
			}
			if bytes.IndexByte(data, 0) >= 0 {
				return nil, fmt.Errorf("binary file is not readable as text")
			}
			lines := strings.Split(string(data), "\n")
			start := intArg(args, "start_line", 1)
			end := intArg(args, "end_line", 0)
			if start < 1 {
				return nil, fmt.Errorf("start_line must be >= 1")
			}
			if end == 0 {
				end = start + maxReadLines - 1
			}
			if end < start {
				return nil, fmt.Errorf("end_line must be >= start_line")
			}
			if end-start+1 > maxReadLines {
				return nil, fmt.Errorf("line range exceeds %d lines", maxReadLines)
			}
			if start > len(lines) {
				return map[string]any{"path": target, "content": "", "total_lines": len(lines), "truncated": false}, nil
			}
			if end > len(lines) {
				end = len(lines)
			}
			content := strings.Join(lines[start-1:end], "\n")
			return map[string]any{
				"path": target, "start_line": start, "end_line": end,
				"total_lines": len(lines), "content": content,
				"truncated": end < len(lines),
			}, nil
		},
	}); err != nil {
		return err
	}

	if err := reg.Register(harness.ToolSpec{
		Name:        "grep",
		Description: "Search text files inside allowed roots with a Go RE2 pattern (read-only).",
		InputSchema: objectSchema(map[string]any{
			"pattern":     map[string]any{"type": "string"},
			"path":        map[string]any{"type": "string"},
			"max_results": map[string]any{"type": "integer"},
		}, "pattern", "path"),
		Handler: func(_ context.Context, args map[string]any) (any, error) {
			pattern, _ := args["pattern"].(string)
			if pattern == "" {
				return nil, fmt.Errorf("pattern is required")
			}
			re, err := regexp.Compile(pattern)
			if err != nil {
				return nil, fmt.Errorf("invalid pattern: %w", err)
			}
			target, err := resolve(args, allowedRoots, "path")
			if err != nil {
				return nil, err
			}
			maxResults := intArg(args, "max_results", 100)
			if maxResults < 1 || maxResults > maxGrepResults {
				return nil, fmt.Errorf("max_results must be within [1,%d]", maxGrepResults)
			}
			files, err := scanner.Discover(target, scanCfg)
			if err != nil {
				return nil, err
			}
			matches := make([]grepMatch, 0)
			scanned := 0
			truncated := false
			for _, file := range files {
				data, err := os.ReadFile(file.Path)
				if err != nil {
					continue
				}
				if bytes.IndexByte(data, 0) >= 0 {
					continue
				}
				scanned++
				for lineIndex, line := range strings.Split(string(data), "\n") {
					if !re.MatchString(line) {
						continue
					}
					if len(matches) >= maxResults {
						truncated = true
						break
					}
					text := strings.TrimSpace(line)
					if len(text) > 500 {
						text = text[:500]
					}
					matches = append(matches, grepMatch{File: filepath.ToSlash(file.Rel), Line: lineIndex + 1, Text: text})
				}
				if truncated {
					break
				}
			}
			return map[string]any{
				"pattern": pattern, "path": target, "files_scanned": scanned,
				"matches": matches, "truncated": truncated,
			}, nil
		},
	}); err != nil {
		return err
	}
	return nil
}

func resolve(args map[string]any, roots []string, key string) (string, error) {
	value, _ := args[key].(string)
	if value == "" {
		return "", fmt.Errorf("%s is required", key)
	}
	return harness.ResolveTargetWithinRoots(value, roots)
}

func intArg(args map[string]any, key string, fallback int) int {
	switch value := args[key].(type) {
	case int:
		return value
	case int64:
		return int(value)
	case float64:
		return int(value)
	default:
		return fallback
	}
}
