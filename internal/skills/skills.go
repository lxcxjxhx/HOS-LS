// Package skills loads controlled SKILL.md-style workflow documentation.
// Skills are declarative data; this package never executes scripts from a
// skill directory.
package skills

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

//go:embed builtin/*/SKILL.md builtin/*/schema.json
var builtinFS embed.FS

type Skill struct {
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	Version      string          `json:"version,omitempty"`
	AllowedTools []string        `json:"allowed_tools,omitempty"`
	Body         string          `json:"body"`
	Schema       json.RawMessage `json:"schema,omitempty"`
}

var namePattern = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

func parse(content string) (Skill, error) {
	trimmed := strings.ReplaceAll(content, "\r\n", "\n")
	if !strings.HasPrefix(trimmed, "---\n") {
		return Skill{}, fmt.Errorf("SKILL.md requires YAML frontmatter")
	}
	rest := trimmed[len("---\n"):]
	end := strings.Index(rest, "\n---\n")
	if end < 0 {
		return Skill{}, fmt.Errorf("SKILL.md frontmatter is not closed")
	}
	header := rest[:end]
	body := strings.TrimSpace(rest[end+len("\n---\n"):])
	skill := Skill{Version: "1", Body: body}
	for _, line := range strings.Split(header, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return Skill{}, fmt.Errorf("invalid frontmatter line %q", line)
		}
		key = strings.TrimSpace(key)
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		switch key {
		case "name":
			skill.Name = value
		case "description":
			skill.Description = value
		case "version":
			skill.Version = value
		case "allowed-tools":
			for _, item := range strings.Split(value, ",") {
				if item = strings.TrimSpace(item); item != "" {
					skill.AllowedTools = append(skill.AllowedTools, item)
				}
			}
		default:
			return Skill{}, fmt.Errorf("unknown frontmatter key %q", key)
		}
	}
	if err := validate(skill); err != nil {
		return Skill{}, err
	}
	return skill, nil
}

func validate(skill Skill) error {
	if !namePattern.MatchString(skill.Name) {
		return fmt.Errorf("invalid skill name %q", skill.Name)
	}
	if strings.TrimSpace(skill.Description) == "" {
		return fmt.Errorf("skill %s requires a description", skill.Name)
	}
	if strings.TrimSpace(skill.Body) == "" {
		return fmt.Errorf("skill %s requires instructions", skill.Name)
	}
	return nil
}

// Builtin returns embedded declarative skills sorted by name.
func Builtin() ([]Skill, error) {
	paths, err := fs.Glob(builtinFS, "builtin/*/SKILL.md")
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	out := make([]Skill, 0, len(paths))
	for _, skillPath := range paths {
		data, err := builtinFS.ReadFile(skillPath)
		if err != nil {
			return nil, err
		}
		skill, err := parse(string(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", skillPath, err)
		}
		dir := filepath.ToSlash(filepath.Dir(skillPath))
		if schema, err := builtinFS.ReadFile(dir + "/schema.json"); err == nil {
			if !json.Valid(schema) {
				return nil, fmt.Errorf("%s/schema.json is not valid JSON", dir)
			}
			skill.Schema = json.RawMessage(schema)
		}
		out = append(out, skill)
	}
	return out, nil
}

// LoadDir loads <root>/<name>/SKILL.md after validating the name; it rejects
// symlinks and does not execute any scripts or commands.
func LoadDir(root, name string) (Skill, error) {
	if !namePattern.MatchString(name) {
		return Skill{}, fmt.Errorf("invalid skill name %q", name)
	}
	dir := filepath.Join(root, name)
	info, err := os.Lstat(dir)
	if err != nil {
		return Skill{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return Skill{}, fmt.Errorf("skill directory must be a real directory")
	}
	skillPath := filepath.Join(dir, "SKILL.md")
	fileInfo, err := os.Lstat(skillPath)
	if err != nil {
		return Skill{}, err
	}
	if fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() {
		return Skill{}, fmt.Errorf("SKILL.md must be a regular non-symlink file")
	}
	data, err := os.ReadFile(skillPath)
	if err != nil {
		return Skill{}, err
	}
	skill, err := parse(string(data))
	if err != nil {
		return Skill{}, err
	}
	if skill.Name != name {
		return Skill{}, fmt.Errorf("skill name %q does not match directory %q", skill.Name, name)
	}
	if schemaData, err := os.ReadFile(filepath.Join(dir, "schema.json")); err == nil {
		if !json.Valid(schemaData) {
			return Skill{}, fmt.Errorf("schema.json is not valid JSON")
		}
		skill.Schema = json.RawMessage(schemaData)
	}
	return skill, nil
}
