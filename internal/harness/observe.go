package harness

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/lxcxjxhx/hos-ls/internal/domain"
)

type RunSummary struct {
	RunID           string         `json:"run_id"`
	Status          string         `json:"status,omitempty"`
	Profile         string         `json:"profile,omitempty"`
	Target          string         `json:"target,omitempty"`
	CreatedAt       string         `json:"created_at,omitempty"`
	FinishedAt      string         `json:"finished_at,omitempty"`
	EventsCount     int            `json:"events_count"`
	Attempt         int            `json:"attempt"`
	Summary         map[string]int `json:"summary,omitempty"`
	Valid           bool           `json:"valid"`
	ValidationError string         `json:"validation_error,omitempty"`
}

type Replay struct {
	SchemaVersion string  `json:"schema_version"`
	RunID         string  `json:"run_id"`
	Status        string  `json:"status"`
	Events        []Event `json:"events"`
}

// List returns read-only summaries for every run directory. Corrupt runs are
// reported with valid=false and do not prevent other runs from being listed.
func (r *Runner) List() ([]RunSummary, error) {
	entries, err := os.ReadDir(r.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []RunSummary{}, nil
		}
		return nil, fmt.Errorf("read harness directory: %w", err)
	}
	summaries := make([]RunSummary, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		runID := entry.Name()
		summary := RunSummary{RunID: runID, Valid: true}
		if err := validateRunID(runID); err != nil {
			summary.Valid = false
			summary.ValidationError = err.Error()
			summaries = append(summaries, summary)
			continue
		}
		snapshot, err := r.Inspect(runID)
		if err != nil {
			summary.Valid = false
			summary.ValidationError = err.Error()
			if manifest, manifestErr := readManifest(filepath.Join(r.runDir(runID), "manifest.json")); manifestErr == nil {
				fillSummary(&summary, manifest, 0, 0)
			}
		} else {
			fillSummary(&summary, snapshot.Manifest, snapshot.EventsCount, snapshot.Attempt)
		}
		summaries = append(summaries, summary)
	}
	sort.SliceStable(summaries, func(i, j int) bool {
		if summaries[i].CreatedAt != summaries[j].CreatedAt {
			if summaries[i].CreatedAt == "" {
				return false
			}
			if summaries[j].CreatedAt == "" {
				return true
			}
			return summaries[i].CreatedAt > summaries[j].CreatedAt
		}
		return summaries[i].RunID < summaries[j].RunID
	})
	return summaries, nil
}

func fillSummary(summary *RunSummary, manifest Manifest, eventsCount, attempt int) {
	summary.Status = manifest.Status
	summary.Profile = manifest.Profile
	summary.Target = manifest.Target
	summary.CreatedAt = manifest.CreatedAt
	summary.FinishedAt = manifest.FinishedAt
	summary.EventsCount = eventsCount
	summary.Attempt = attempt
	summary.Summary = manifest.Summary
}

// Replay verifies a stored run and returns its events without modifying files
// or executing any tool.
func (r *Runner) Replay(runID string) (Replay, error) {
	_, manifest, events, err := r.loadVerified(runID)
	if err != nil {
		return Replay{}, err
	}
	return Replay{SchemaVersion: SchemaVersion, RunID: runID, Status: manifest.Status, Events: events}, nil
}

// Result verifies a stored completed run and returns its saved scan result
// without executing any tool.
func (r *Runner) Result(runID string) (domain.ScanResult, error) {
	dir, manifest, _, err := r.loadVerified(runID)
	if err != nil {
		return domain.ScanResult{}, err
	}
	if manifest.Status != "completed" {
		return domain.ScanResult{}, fmt.Errorf("run %s status is %s; no completed result", runID, manifest.Status)
	}
	if manifest.ArtifactHashes["result.json"] == "" {
		return domain.ScanResult{}, fmt.Errorf("run %s missing result.json hash", runID)
	}
	data, err := os.ReadFile(artifactPath(dir, manifest, "result", "result.json"))
	if err != nil {
		return domain.ScanResult{}, fmt.Errorf("read stored result: %w", err)
	}
	var result domain.ScanResult
	if err := json.Unmarshal(data, &result); err != nil {
		return domain.ScanResult{}, fmt.Errorf("parse stored result: %w", err)
	}
	return result, nil
}

func (r *Runner) loadVerified(runID string) (string, Manifest, []Event, error) {
	if err := validateRunID(runID); err != nil {
		return "", Manifest{}, nil, err
	}
	dir := r.runDir(runID)
	manifest, err := readManifest(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return "", Manifest{}, nil, err
	}
	if manifest.RunID != runID {
		return "", Manifest{}, nil, fmt.Errorf("manifest run_id %q does not match %q", manifest.RunID, runID)
	}
	events, err := readEvents(artifactPath(dir, manifest, "events", "events.jsonl"))
	if err != nil {
		return "", Manifest{}, nil, err
	}
	if err := verifyHashes(dir, manifest); err != nil {
		return "", Manifest{}, nil, err
	}
	return dir, manifest, events, nil
}
