package harness

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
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
	if err := validateRunID(runID); err != nil {
		return Replay{}, err
	}
	dir := r.runDir(runID)
	manifest, err := readManifest(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return Replay{}, err
	}
	if manifest.RunID != runID {
		return Replay{}, fmt.Errorf("manifest run_id %q does not match %q", manifest.RunID, runID)
	}
	events, err := readEvents(artifactPath(dir, manifest, "events", "events.jsonl"))
	if err != nil {
		return Replay{}, err
	}
	if err := verifyHashes(dir, manifest); err != nil {
		return Replay{}, err
	}
	return Replay{SchemaVersion: SchemaVersion, RunID: runID, Status: manifest.Status, Events: events}, nil
}
