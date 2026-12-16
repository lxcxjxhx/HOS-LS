// Package harness implements the audit run state machine, append-only events,
// artifacts, replay/inspect and safe resume for the Go rewrite.
package harness

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/lxcxjxhx/hos-ls/internal/domain"
)

const SchemaVersion = "1"

var runIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type Event struct {
	Seq  int            `json:"seq"`
	Type string         `json:"type"`
	At   string         `json:"at"`
	Data map[string]any `json:"data,omitempty"`
}

type Manifest struct {
	SchemaVersion  string            `json:"schema_version"`
	RunID          string            `json:"run_id"`
	Mode           string            `json:"mode"`
	Profile        string            `json:"profile"`
	Status         string            `json:"status"`
	Target         string            `json:"target,omitempty"`
	CreatedAt      string            `json:"created_at"`
	FinishedAt     string            `json:"finished_at,omitempty"`
	Tools          []string          `json:"tools,omitempty"`
	Artifacts      map[string]string `json:"artifacts,omitempty"`
	Summary        map[string]int    `json:"summary,omitempty"`
	ArtifactHashes map[string]string `json:"artifact_hashes,omitempty"`
	Error          string            `json:"error,omitempty"`
}

type Snapshot struct {
	SchemaVersion string         `json:"schema_version"`
	RunID         string         `json:"run_id"`
	Status        string         `json:"status"`
	Target        string         `json:"target,omitempty"`
	Tools         []string       `json:"tools,omitempty"`
	EventsCount   int            `json:"events_count"`
	Attempt       int            `json:"attempt"`
	Summary       map[string]int `json:"summary,omitempty"`
	Error         string         `json:"error,omitempty"`
	CreatedAt     string         `json:"created_at,omitempty"`
	ResultFile    string         `json:"result_file,omitempty"`
	ArtifactDir   string         `json:"artifact_dir,omitempty"`
	Manifest      Manifest       `json:"manifest"`
}

type Run struct {
	RunID       string
	ArtifactDir string
	Resumed     bool
	Result      domain.ScanResult
	Manifest    Manifest
}

type Runner struct {
	Dir      string
	Registry *Registry
	Now      func() time.Time
}

func NewRunner(dir string, registry *Registry) *Runner {
	if strings.TrimSpace(dir) == "" {
		dir = ".hos-ls/runs"
	}
	if registry == nil {
		registry = NewRegistry()
	}
	return &Runner{Dir: dir, Registry: registry, Now: time.Now}
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func newRunID(now time.Time) string {
	var buf [4]byte
	_, _ = rand.Read(buf[:])
	return fmt.Sprintf("run-%s-%s", now.UTC().Format("20060102T150405Z"), hex.EncodeToString(buf[:]))
}

func validateRunID(runID string) error {
	if !runIDPattern.MatchString(runID) || strings.Contains(runID, "..") || strings.ContainsAny(runID, `/\`) {
		return fmt.Errorf("invalid run id: %q", runID)
	}
	return nil
}

func (r *Runner) runDir(runID string) string {
	return filepath.Join(r.Dir, runID)
}

func (r *Runner) RunScan(ctx context.Context, target string) (Run, error) {
	return r.RunTool(ctx, "security_scan", map[string]any{"target": target})
}

// RunTool executes a registered tool as a harness run and persists artifacts.
// The tool must return domain.ScanResult (the shared run result contract).
func (r *Runner) RunTool(ctx context.Context, toolName string, args map[string]any) (Run, error) {
	return r.runTool(ctx, toolName, args)
}

func (r *Runner) runTool(ctx context.Context, toolName string, args map[string]any) (Run, error) {
	now := r.now().UTC()
	runID := newRunID(now)
	artifactDir := r.runDir(runID)
	if err := os.MkdirAll(artifactDir, 0o755); err != nil {
		return Run{}, err
	}
	eventsPath := filepath.Join(artifactDir, "events.jsonl")
	resultPath := filepath.Join(artifactDir, "result.json")
	manifestPath := filepath.Join(artifactDir, "manifest.json")
	target, _ := args["target"].(string)
	profile := toolName
	switch toolName {
	case "security_scan":
		profile = "scan"
	case "audit_review":
		profile = "audit"
	}
	manifest := Manifest{
		SchemaVersion: SchemaVersion,
		RunID:         runID,
		Mode:          "harness",
		Profile:       profile,
		Status:        "running",
		Target:        target,
		CreatedAt:     now.Format(time.RFC3339Nano),
		Tools:         []string{toolName},
		Artifacts:     map[string]string{"events": "events.jsonl", "result": "result.json"},
	}
	if err := writeJSONAtomic(manifestPath, manifest); err != nil {
		return Run{}, err
	}
	seq := 0
	appendEvent := func(eventType string, data map[string]any) error {
		seq++
		event := Event{Seq: seq, Type: eventType, At: r.now().UTC().Format(time.RFC3339Nano), Data: data}
		line, err := json.Marshal(event)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(eventsPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, writeErr := f.Write(append(line, '\n'))
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		return closeErr
	}
	fail := func(cause error) (Run, error) {
		_ = appendEvent("tool.error", map[string]any{"tool": toolName, "error": cause.Error()})
		_ = appendEvent("run.failed", map[string]any{"error": cause.Error()})
		manifest.Status = "failed"
		manifest.Error = cause.Error()
		manifest.FinishedAt = r.now().UTC().Format(time.RFC3339Nano)
		if hash, err := fileSHA256(eventsPath); err == nil {
			manifest.ArtifactHashes = map[string]string{"events.jsonl": hash}
		}
		_ = writeJSONAtomic(manifestPath, manifest)
		return Run{RunID: runID, ArtifactDir: artifactDir, Manifest: manifest}, cause
	}

	if err := appendEvent("run.started", map[string]any{"tool": toolName, "target": target}); err != nil {
		return Run{}, err
	}
	if err := appendEvent("tool.call", map[string]any{"tool": toolName, "attempt": 1, "arguments": args}); err != nil {
		return Run{}, err
	}
	started := r.now()
	resultValue, err := r.Registry.Execute(ctx, toolName, args)
	if err != nil {
		return fail(err)
	}
	scanResult, ok := resultValue.(domain.ScanResult)
	if !ok {
		return fail(fmt.Errorf("tool %s returned unsupported result type %T", toolName, resultValue))
	}
	durationMS := r.now().Sub(started).Milliseconds()
	if err := writeJSONAtomic(resultPath, scanResult); err != nil {
		return fail(err)
	}
	if err := appendEvent("tool.result", map[string]any{"tool": toolName, "attempt": 1, "duration_ms": durationMS, "summary": scanResult.Summary}); err != nil {
		return fail(err)
	}
	if err := appendEvent("run.completed", map[string]any{"findings": len(scanResult.Findings)}); err != nil {
		return fail(err)
	}
	eventsHash, err := fileSHA256(eventsPath)
	if err != nil {
		return fail(err)
	}
	resultHash, err := fileSHA256(resultPath)
	if err != nil {
		return fail(err)
	}
	manifest.Status = "completed"
	manifest.FinishedAt = r.now().UTC().Format(time.RFC3339Nano)
	manifest.Summary = scanResult.Summary
	manifest.ArtifactHashes = map[string]string{"events.jsonl": eventsHash, "result.json": resultHash}
	if err := writeJSONAtomic(manifestPath, manifest); err != nil {
		return Run{}, err
	}
	return Run{RunID: runID, ArtifactDir: artifactDir, Result: scanResult, Manifest: manifest}, nil
}

func readManifest(path string) (Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, err
	}
	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return Manifest{}, fmt.Errorf("parse manifest: %w", err)
	}
	if manifest.RunID == "" || manifest.SchemaVersion == "" {
		return Manifest{}, fmt.Errorf("manifest missing run_id/schema_version")
	}
	return manifest, nil
}

func readEvents(path string) ([]Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	events := make([]Event, 0)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var event Event
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			return nil, fmt.Errorf("corrupt event line: %w", err)
		}
		events = append(events, event)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if err := validateReplay(events); err != nil {
		return nil, err
	}
	return events, nil
}

func validateReplay(events []Event) error {
	if len(events) == 0 {
		return fmt.Errorf("events log is empty")
	}
	if events[0].Type != "run.started" {
		return fmt.Errorf("first event must be run.started")
	}
	pendingCall := 0
	for i, event := range events {
		if event.Seq != i+1 {
			return fmt.Errorf("event sequence gap at index %d: got %d want %d", i, event.Seq, i+1)
		}
		switch event.Type {
		case "tool.call":
			pendingCall++
		case "tool.result", "tool.error":
			if pendingCall == 0 {
				return fmt.Errorf("event %s without pending tool.call at seq %d", event.Type, event.Seq)
			}
			pendingCall--
		}
	}
	return nil
}

func artifactPath(dir string, manifest Manifest, key, fallback string) string {
	if manifest.Artifacts != nil {
		if name := manifest.Artifacts[key]; name != "" {
			return filepath.Join(dir, name)
		}
	}
	return filepath.Join(dir, fallback)
}

func verifyHashes(dir string, manifest Manifest) error {
	eventsPath := artifactPath(dir, manifest, "events", "events.jsonl")
	expectedEvents := manifest.ArtifactHashes["events.jsonl"]
	if expectedEvents == "" {
		return fmt.Errorf("manifest missing events.jsonl hash")
	}
	actualEvents, err := fileSHA256(eventsPath)
	if err != nil {
		return fmt.Errorf("hash events: %w", err)
	}
	if actualEvents != expectedEvents {
		return fmt.Errorf("events.jsonl hash mismatch")
	}
	if expectedResult, hasExpected := manifest.ArtifactHashes["result.json"]; hasExpected && expectedResult != "" {
		resultPath := artifactPath(dir, manifest, "result", "result.json")
		actualResult, err := fileSHA256(resultPath)
		if err != nil {
			return fmt.Errorf("hash result: %w", err)
		}
		if actualResult != expectedResult {
			return fmt.Errorf("result.json hash mismatch")
		}
	}
	return nil
}

func lastToolCall(events []Event) (string, map[string]any, int) {
	var tool string
	var args map[string]any
	attempt := 0
	for _, event := range events {
		if event.Type != "tool.call" {
			continue
		}
		tool, _ = event.Data["tool"].(string)
		args, _ = event.Data["arguments"].(map[string]any)
		switch value := event.Data["attempt"].(type) {
		case float64:
			attempt = int(value)
		case int:
			attempt = value
		}
	}
	if attempt < 1 {
		attempt = 1
	}
	return tool, args, attempt
}

func (r *Runner) Inspect(runID string) (Snapshot, error) {
	if err := validateRunID(runID); err != nil {
		return Snapshot{}, err
	}
	dir := r.runDir(runID)
	manifest, err := readManifest(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return Snapshot{}, err
	}
	if manifest.RunID != runID {
		return Snapshot{}, fmt.Errorf("manifest run_id %q does not match %q", manifest.RunID, runID)
	}
	events, err := readEvents(artifactPath(dir, manifest, "events", "events.jsonl"))
	if err != nil {
		return Snapshot{}, err
	}
	if err := verifyHashes(dir, manifest); err != nil {
		return Snapshot{}, err
	}
	return Snapshot{
		SchemaVersion: SchemaVersion,
		RunID:         manifest.RunID,
		Status:        manifest.Status,
		Target:        manifest.Target,
		Tools:         manifest.Tools,
		EventsCount:   len(events),
		Attempt:       lastAttempt(events),
		Summary:       manifest.Summary,
		Error:         manifest.Error,
		CreatedAt:     manifest.CreatedAt,
		ResultFile:    "result.json",
		ArtifactDir:   dir,
		Manifest:      manifest,
	}, nil
}

func lastAttempt(events []Event) int {
	_, _, attempt := lastToolCall(events)
	return attempt
}

func (r *Runner) Resume(ctx context.Context, runID string) (Run, error) {
	if err := validateRunID(runID); err != nil {
		return Run{}, err
	}
	dir := r.runDir(runID)
	manifest, err := readManifest(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return Run{}, err
	}
	if manifest.RunID != runID {
		return Run{}, fmt.Errorf("manifest run_id does not match %q", runID)
	}
	events, err := readEvents(artifactPath(dir, manifest, "events", "events.jsonl"))
	if err != nil {
		return Run{}, err
	}
	if err := verifyHashes(dir, manifest); err != nil {
		return Run{}, err
	}
	resultPath := artifactPath(dir, manifest, "result", "result.json")
	if manifest.Status == "completed" {
		data, err := os.ReadFile(resultPath)
		if err != nil {
			return Run{}, fmt.Errorf("read stored result: %w", err)
		}
		var result domain.ScanResult
		if err := json.Unmarshal(data, &result); err != nil {
			return Run{}, fmt.Errorf("parse stored result: %w", err)
		}
		return Run{RunID: runID, ArtifactDir: dir, Resumed: true, Result: result, Manifest: manifest}, nil
	}
	toolName, args, attempt := lastToolCall(events)
	if toolName == "" {
		return Run{}, fmt.Errorf("no tool.call event to resume")
	}
	eventsPath := artifactPath(dir, manifest, "events", "events.jsonl")
	seq := len(events)
	appendEvent := func(eventType string, data map[string]any) error {
		seq++
		event := Event{Seq: seq, Type: eventType, At: r.now().UTC().Format(time.RFC3339Nano), Data: data}
		line, err := json.Marshal(event)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(eventsPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, writeErr := f.Write(append(line, '\n'))
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		return closeErr
	}
	nextAttempt := attempt + 1
	if err := appendEvent("run.resumed", map[string]any{"attempt": nextAttempt, "previous_status": manifest.Status}); err != nil {
		return Run{}, err
	}
	if err := appendEvent("tool.call", map[string]any{"tool": toolName, "attempt": nextAttempt, "arguments": args}); err != nil {
		return Run{}, err
	}
	started := r.now()
	resultValue, err := r.Registry.Execute(ctx, toolName, args)
	if err != nil {
		_ = appendEvent("tool.error", map[string]any{"tool": toolName, "attempt": nextAttempt, "error": err.Error()})
		_ = appendEvent("run.failed", map[string]any{"error": err.Error()})
		manifest.Status = "failed"
		manifest.Error = err.Error()
		manifest.FinishedAt = r.now().UTC().Format(time.RFC3339Nano)
		if hash, hashErr := fileSHA256(eventsPath); hashErr == nil {
			manifest.ArtifactHashes = map[string]string{"events.jsonl": hash}
		}
		_ = writeJSONAtomic(filepath.Join(dir, "manifest.json"), manifest)
		return Run{RunID: runID, ArtifactDir: dir, Manifest: manifest}, err
	}
	scanResult, ok := resultValue.(domain.ScanResult)
	if !ok {
		return Run{}, fmt.Errorf("tool %s returned unsupported result type %T", toolName, resultValue)
	}
	if err := writeJSONAtomic(resultPath, scanResult); err != nil {
		return Run{}, err
	}
	if err := appendEvent("tool.result", map[string]any{"tool": toolName, "attempt": nextAttempt, "duration_ms": r.now().Sub(started).Milliseconds(), "summary": scanResult.Summary}); err != nil {
		return Run{}, err
	}
	if err := appendEvent("run.completed", map[string]any{"findings": len(scanResult.Findings)}); err != nil {
		return Run{}, err
	}
	eventsHash, err := fileSHA256(eventsPath)
	if err != nil {
		return Run{}, err
	}
	resultHash, err := fileSHA256(resultPath)
	if err != nil {
		return Run{}, err
	}
	manifest.Status = "completed"
	manifest.FinishedAt = r.now().UTC().Format(time.RFC3339Nano)
	manifest.Error = ""
	manifest.Summary = scanResult.Summary
	manifest.ArtifactHashes = map[string]string{"events.jsonl": eventsHash, "result.json": resultHash}
	if err := writeJSONAtomic(filepath.Join(dir, "manifest.json"), manifest); err != nil {
		return Run{}, err
	}
	return Run{RunID: runID, ArtifactDir: dir, Resumed: true, Result: scanResult, Manifest: manifest}, nil
}

func fileSHA256(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func writeJSONAtomic(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// IsArtifactError reports whether an error indicates corrupt or missing harness artifacts.
func IsArtifactError(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission)
}
