package harness

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"sync"
)

type Handler func(ctx context.Context, args map[string]any) (any, error)

type ToolSpec struct {
	Name        string
	Description string
	InputSchema map[string]any
	Handler     Handler
}

type ToolView struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema"`
}

type Registry struct {
	mu    sync.RWMutex
	tools map[string]ToolSpec
	order []string
}

var toolNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

func NewRegistry() *Registry {
	return &Registry{tools: make(map[string]ToolSpec)}
}

func (r *Registry) Register(spec ToolSpec) error {
	if !toolNamePattern.MatchString(spec.Name) {
		return fmt.Errorf("invalid tool name %q", spec.Name)
	}
	if spec.Description == "" {
		return fmt.Errorf("tool %s requires a description", spec.Name)
	}
	if spec.Handler == nil {
		return fmt.Errorf("tool %s requires a handler", spec.Name)
	}
	if spec.InputSchema == nil {
		return fmt.Errorf("tool %s requires an input schema", spec.Name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.tools[spec.Name]; exists {
		return fmt.Errorf("tool %s already registered", spec.Name)
	}
	r.tools[spec.Name] = spec
	r.order = append(r.order, spec.Name)
	return nil
}

func (r *Registry) List() []ToolView {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ToolView, 0, len(r.order))
	for _, name := range r.order {
		spec := r.tools[name]
		out = append(out, ToolView{Name: spec.Name, Description: spec.Description, InputSchema: spec.InputSchema})
	}
	return out
}

func (r *Registry) Get(name string) (ToolSpec, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	spec, ok := r.tools[name]
	return spec, ok
}

func (r *Registry) Execute(ctx context.Context, name string, args map[string]any) (any, error) {
	spec, ok := r.Get(name)
	if !ok {
		return nil, fmt.Errorf("unknown tool: %s", name)
	}
	if args == nil {
		args = map[string]any{}
	}
	if err := ValidateArgs(spec.InputSchema, args); err != nil {
		return nil, fmt.Errorf("tool %s: %w", name, err)
	}
	return spec.Handler(ctx, args)
}

// ValidateArgs implements the small closed-schema subset used by HOS tools:
// object type, typed properties, required fields, enum and additionalProperties.
func ValidateArgs(schema map[string]any, args map[string]any) error {
	if schema == nil {
		return nil
	}
	if typ, _ := schema["type"].(string); typ != "object" {
		return fmt.Errorf("schema must be object")
	}
	properties, _ := schema["properties"].(map[string]any)
	for _, rawProp := range properties {
		prop, _ := rawProp.(map[string]any)
		if prop == nil {
			continue
		}
		if typ, _ := prop["type"].(string); typ == "object" {
			// Nested objects are accepted as map values for future tools.
			continue
		}
	}
	required, _ := schema["required"].([]any)
	for _, item := range required {
		key, _ := item.(string)
		if key == "" {
			continue
		}
		if _, exists := args[key]; !exists {
			return fmt.Errorf("missing required argument %q", key)
		}
	}
	if additional, ok := schema["additionalProperties"].(bool); ok && !additional {
		keys := make([]string, 0, len(args))
		for key := range args {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if _, exists := properties[key]; !exists {
				return fmt.Errorf("unexpected argument %q", key)
			}
		}
	}
	for key, value := range args {
		rawProp, exists := properties[key]
		if !exists {
			continue
		}
		prop, _ := rawProp.(map[string]any)
		typ, _ := prop["type"].(string)
		switch typ {
		case "", "any":
		case "string":
			if _, ok := value.(string); !ok {
				return fmt.Errorf("argument %q must be string", key)
			}
		case "integer":
			switch value.(type) {
			case int, int64, float64:
			default:
				return fmt.Errorf("argument %q must be integer", key)
			}
		case "boolean":
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("argument %q must be boolean", key)
			}
		case "object":
			if _, ok := value.(map[string]any); !ok {
				return fmt.Errorf("argument %q must be object", key)
			}
		case "array":
			switch value.(type) {
			case []any, []string:
			default:
				return fmt.Errorf("argument %q must be array", key)
			}
		}
		if enum, ok := prop["enum"].([]any); ok && len(enum) > 0 {
			allowed := false
			for _, item := range enum {
				if fmt.Sprint(item) == fmt.Sprint(value) {
					allowed = true
					break
				}
			}
			if !allowed {
				return fmt.Errorf("argument %q has unsupported value", key)
			}
		}
	}
	return nil
}
