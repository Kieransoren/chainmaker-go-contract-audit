package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// A source-tool comparison only. There are no model calls or safety labels.
func TestV235Known79SourceToolComparison(t *testing.T) {
	type item struct {
		ID    string            `json:"case_id"`
		Path  string            `json:"path"`
		Files map[string]string `json:"files"`
	}
	raw, err := os.ReadFile("testdata/v235/known79-public.json")
	if err != nil {
		t.Fatal(err)
	}
	var items []item
	if json.Unmarshal(raw, &items) != nil || len(items) != 79 {
		t.Fatal("frozen79 manifest required")
	}
	root := filepath.Join("..", "..")
	snapshots := make([]Snapshot, len(items))
	legacy := make([][]BusinessCheck, len(items))
	current := make([][]BusinessCheck, len(items))
	for i, item := range items {
		s, err := SnapshotDir(filepath.Join(root, filepath.FromSlash(item.Path)))
		if err != nil {
			t.Fatal(item.ID, err)
		}
		if len(s.Manifest.Files) != len(item.Files) {
			t.Fatal(item.ID, "file count")
		}
		for _, file := range s.Manifest.Files {
			if item.Files[file.Path] != file.SHA256 {
				t.Fatal(item.ID, file.Path)
			}
		}
		s.sdkPaths222 = true
		s.replayCoverage226 = true
		s.sdkPathIndex222 = buildSDKPathIndex222(s)
		snapshots[i] = s
		s.replayMethods235 = false
		legacy[i] = checkReplayRequirements(s)
		s.replayMethods235 = true
		current[i] = checkReplayRequirements(s)
	}
	rows := []map[string]interface{}{}
	changed := 0
	for i, item := range items {
		different := string(JSON(legacy[i])) != string(JSON(current[i]))
		if different {
			changed++
		}
		if item.ID == "c2281e1b35a0" {
			if !different || len(legacy[i]) != 1 || len(current[i]) != 1 || legacy[i][0].SourceStatus != "UNSUPPORTED_FLOW" || current[i][0].SourceStatus != "GUARD_AND_MARKER_PRESENT" || len(current[i][0].ResolvedReads) != 1 {
				t.Fatal(item.ID, string(JSON(legacy[i])), string(JSON(current[i])))
			}
		} else if different {
			t.Fatal("unexpected other-source change", item.ID, string(JSON(legacy[i])), string(JSON(current[i])))
		}
		rows = append(rows, map[string]interface{}{"case_id": item.ID, "source_digest": snapshots[i].Digest, "changed": different, "legacy_checks": legacy[i], "current_checks": current[i]})
	}
	if changed != 1 {
		t.Fatal("expected one specifically supported source expansion", changed)
	}
	// Repeated ABBA order makes the time scope explicit. These are development-
	// exposed sources and local AST work, never fresh full-audit/Serving latency.
	timings := []map[string]interface{}{}
	for repeat := 0; repeat < 3; repeat++ {
		for position, enabled := range []bool{false, true, true, false} {
			results := make([][]BusinessCheck, len(items))
			jobs := make(chan int, len(items))
			for i := range items {
				jobs <- i
			}
			close(jobs)
			begin := time.Now()
			var wg sync.WaitGroup
			for worker := 0; worker < 4; worker++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := range jobs {
						s := snapshots[i]
						s.replayMethods235 = enabled
						results[i] = checkReplayRequirements(s)
					}
				}()
			}
			wg.Wait()
			elapsed := float64(time.Since(begin)) / float64(time.Millisecond)
			for i, result := range results {
				expected := legacy[i]
				if enabled {
					expected = current[i]
				}
				if string(JSON(result)) != string(JSON(expected)) {
					t.Fatal("parallel result changed", items[i].ID)
				}
			}
			timings = append(timings, map[string]interface{}{"repeat": repeat, "position": position, "method_reads235": enabled, "workers": 4, "source_units": 79, "wall_ms": elapsed})
		}
	}
	if out := os.Getenv("AUDIT_METHOD235_OBSERVATIONS"); out != "" {
		value := map[string]interface{}{"status": "PASS_ONE_SUPPORTED_SOURCE_EXPANSION_OTHER78_IDENTICAL", "unique_known_sources": 79, "unchanged_sources": 78, "expanded_sources": 1, "rows": rows, "timings": timings, "actual_provider_requests": 0, "source_executed": false, "node_operations": 0, "chain_writes": 0, "unknown_accuracy": nil, "scope": "Local source tool only; preloaded byte-pinned snapshots, same SDK and policy. Timing includes parser/source checks but excludes snapshot IO, model, complete Run and content review. ABBA3,4workers; sources already development exposed. No causal online speed or overall safety claim."}
		if err := os.WriteFile(out, JSON(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
}
