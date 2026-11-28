package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestF9EnvironmentLocatedImportReplay(t *testing.T) {
	fixture := os.Getenv("AUDIT_F9_IMPORT_LOCATION_REPLAY")
	if fixture == "" {
		t.Skip("requires the frozen paired Web response")
	}
	raw, err := os.ReadFile(filepath.Join(fixture, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var prior Report
	if err := json.Unmarshal(raw, &prior); err != nil ||
		prior.Quality == nil || len(prior.Quality.Calls) != 3 || len(prior.Quality.Candidates) != 1 {
		t.Fatalf("invalid archived input: %v", err)
	}
	calls := prior.Quality.Calls
	if calls[2].Stage != "candidate_review_repair" || prior.Quality.Execution != "PARTIAL" {
		t.Fatal("paired-source replay did not restore the failed repair")
	}
	path := filepath.Join(fixture, "source")
	session := &unifiedSession{q: Request{Path: path}, r: Report{Quality: &QualityReport{}}}
	if err := snapshotStage(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	if session.source.Digest != prior.SourceDigest {
		t.Fatal("recorded source digest changed")
	}
	var repair ReviewOutput
	if err := json.Unmarshal([]byte(calls[2].RawOutput), &repair); err != nil || len(repair.Decisions) != 1 {
		t.Fatalf("recorded repair changed: %v", err)
	}
	finding := patchFinding(prior.Quality.Candidates[0].Draft, repair.Decisions[0].Patch)
	proof, owner := environmentAdviceCleanup(session.source, finding)
	if proof == nil || proof.Import.File != "service.go" {
		t.Fatal("cannot bind the file-scoped import")
	}
	for _, control := range []struct {
		name, text string
		unresolved bool
	}{
		{"actual_repair", finding.Suggestion, false},
		{"same_file", "删除 os.Getenv 调用。随后删除 service.go 中不再使用的 os 导入。", false},
		{"file_before_action", "删除 os.Getenv 调用。在 service.go 中删除 os 导入。", false},
		{"wrong_file", "删除 os.Getenv 调用。随后删除 helper.go 中的 os 导入。", true},
		{"wrong_file_before_action", "删除 os.Getenv 调用。在 helper.go 中删除 os 导入。", true},
		{"retained_import", "删除 os.Getenv 调用。无需删除该文件的 os 导入。", true},
	} {
		t.Run(control.name, func(t *testing.T) {
			changed := finding
			changed.Suggestion = control.text
			if (environmentImportFailure(changed, proof) != nil) != control.unresolved {
				t.Fatal("incorrect import obligation", control.name)
			}
		})
	}
	for _, control := range []struct {
		name, text string
		unresolved bool
	}{
		{"actual_presence", finding.Preconditions, true},
		{"bound_single_key", "调用 record，args[\"body\"] 必须存在。", true},
		{"wrong_map", "调用 record，other[\"body\"] 存在。", false},
		{"unknown_key", "调用 record，args[\"unrelated\"] 存在。", false},
		{"hypothesis", "假设 args[\"body\"] 与 args[\"key\"] 存在，仅说明该示例。", false},
		{"requirement_denial", "源码不要求 args[\"body\"] 存在。", false},
		{"existence_question", "args[\"body\"] 存在与否只能按源码判断。", false},
	} {
		t.Run(control.name, func(t *testing.T) {
			changed := finding
			changed.Preconditions = control.text
			if (environmentArgumentFailure(changed, owner) != nil) != control.unresolved {
				t.Fatal("incorrect map presence obligation", control.name)
			}
		})
	}
	count := 0
	caller := func(_ context.Context, _ ModelConfig, _ string, _ interface{}, out interface{}) (Usage, error) {
		index := count
		count++
		if index >= 2 {
			t.Fatal("source-bound repair issued an extra request")
		}
		return Usage{Requests: 1, CostKnownUSD: true}, json.Unmarshal([]byte(calls[index].RawOutput), out)
	}
	report, err := runUnified(context.Background(), Store{Root: t.TempDir()},
		Request{Project: "f9-import-location-replay", Path: path, Mode: "audit", Model: qualityTestConfig()}, caller)
	if err != nil || report.Quality == nil || count != 2 || report.Quality.Execution != "COMPLETE" || report.Quality.SourceExecuted ||
		report.Quality.FixVerification != "NOT_TESTED" || report.SourceDigest != prior.SourceDigest || len(report.Findings) != 1 ||
		len(report.Quality.Candidates) != 1 || report.Quality.HostSourceRepair244 == nil ||
		!strings.Contains(report.Findings[0].Preconditions, "未设置和设置为空均保留原输入") {
		t.Fatalf("source-bound final report was not preserved: %v, %d calls", err, count)
	}
}
