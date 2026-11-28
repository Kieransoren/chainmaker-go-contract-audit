package audit

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func liveF9SourceFixture(t *testing.T, name string) (Report, string, Snapshot) {
	t.Helper()
	root := os.Getenv("AUDIT_F9_LIVE038_FIXTURES")
	if root == "" {
		t.Skip("requires pinned live response fixtures")
	}
	source := filepath.Join(root, name, "source")
	raw, err := os.ReadFile(filepath.Join(root, name, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recorded Report
	if err := json.Unmarshal(raw, &recorded); err != nil || recorded.Quality == nil {
		t.Fatalf("recorded report invalid: %v", err)
	}
	s := &unifiedSession{q: Request{Path: source}, r: Report{Quality: &QualityReport{}}}
	if err := snapshotStage(context.Background(), s); err != nil || s.source.Digest != recorded.SourceDigest {
		t.Fatalf("fixture source drift: %v", err)
	}
	return recorded, source, s.source
}

func replayLiveF9Source(t *testing.T, source string, recorded Report) (Report, []string) {
	t.Helper()
	var served []string
	caller := func(_ context.Context, _ ModelConfig, _ string, _ interface{}, out interface{}) (Usage, error) {
		i := len(served)
		if i >= len(recorded.Quality.Calls) {
			served = append(served, "unrecorded")
			return Usage{CostKnownUSD: true}, errors.New("NO_RECORDED_RESPONSE")
		}
		call := recorded.Quality.Calls[i]
		served = append(served, call.Stage)
		return Usage{Requests: 1, CostKnownUSD: true}, json.Unmarshal([]byte(call.RawOutput), out)
	}
	report, err := runUnified(context.Background(), Store{Root: t.TempDir()},
		Request{Project: "rule038-live-f9-source-replay", Path: source, Mode: "audit", Model: qualityTestConfig()}, caller)
	if err != nil || report.Quality == nil || report.SourceDigest != recorded.SourceDigest ||
		report.Quality.SourceExecuted || report.Quality.Semantics != "UNREVIEWED" || report.Quality.FixVerification != "NOT_TESTED" {
		t.Fatalf("unexpected replay state: %v", err)
	}
	return report, served
}

func TestF9Live038ImportCausalModifier(t *testing.T) {
	recorded, path, source := liveF9SourceFixture(t, "environment")
	if recorded.Quality.Execution != "PARTIAL" || len(recorded.Quality.Calls) != 3 || len(recorded.Quality.Candidates) != 1 {
		t.Fatal("expected recorded environment repair failure")
	}
	var decisions ReviewOutput
	last := recorded.Quality.Calls[2]
	if last.Stage != "candidate_review_repair" || json.Unmarshal([]byte(last.RawOutput), &decisions) != nil || len(decisions.Decisions) != 1 {
		t.Fatal("recorded repair changed")
	}
	final := patchFinding(recorded.Quality.Candidates[0].Draft, decisions.Decisions[0].Patch)
	proof, owner := environmentAdviceCleanup(source, final)
	if proof == nil || ValidateEvidence(source, proof.Import) != nil || ValidateEvidence(source, proof.Read) != nil {
		t.Fatal("import binding lost")
	}
	base := os.Getenv("AUDIT_F9_LIVE038_BASELINE") == "1"
	if (environmentImportFailure(final, proof) != nil) != base || environmentArgumentFailure(final, owner) != nil {
		t.Fatal("recorded corrected fields classified incorrectly")
	}
	for _, tc := range []struct{ name, text string }{
		{"wrong_file", "删除 os.Getenv。随后删除 helper.go 中因此不再使用的 os 导入。"},
		{"retained_import", "删除 os.Getenv。无需删除 service.go 中因此不再使用的 os 导入。"},
		{"unrelated_package", "删除 os.Getenv。随后删除 service.go 中因此不再使用的 io 导入。"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := final
			changed.Suggestion = tc.text
			if environmentImportFailure(changed, proof) == nil {
				t.Fatal("fake import cleanup passed")
			}
		})
	}
	if draft := recorded.Quality.Candidates[0].Draft; environmentImportFailure(draft, proof) == nil {
		t.Fatal("old missing import cleanup passed")
	}
	report, served := replayLiveF9Source(t, path, recorded)
	if len(report.Findings) != 1 || report.Findings[0].Category != "CM-G02" {
		t.Fatal("classification changed")
	}
	if base {
		if report.Quality.Execution != "PARTIAL" || len(served) != 3 {
			t.Fatal("baseline does not reproduce the live failure")
		}
		return
	}
	if report.Quality.Execution != "COMPLETE" || len(served) != 2 || !strings.Contains(report.Findings[0].Suggestion, "因此不再使用的") {
		t.Fatalf("corrected fields did not reach the report: %s %v", report.Quality.Execution, served)
	}
}

func TestF9Live038ReplayVisibilityScope(t *testing.T) {
	recorded, path, source := liveF9SourceFixture(t, "replay")
	if recorded.Quality.Execution != "COMPLETE" || len(recorded.Quality.Calls) != 2 || len(recorded.Quality.BusinessChecks) != 1 {
		t.Fatal("expected recorded business scope")
	}
	c := recorded.Quality.BusinessChecks[0]
	if c.Proposal == nil || !delegatedReplayCanonical(source, c) || !replayEmptyAttemptCondition(c, c.Proposal.Preconditions) {
		t.Fatal("replay source or empty-read premise not bound")
	}
	base := os.Getenv("AUDIT_F9_LIVE038_BASELINE") == "1"
	for _, tc := range []struct {
		name, text string
		bad        bool
	}{
		{"recorded", c.Proposal.Preconditions, true},
		{"explicit_necessity", "第二次标记读取必须为空，并且必须确保前次标记写入可见。", true},
		{"postfix_necessity", "第二次标记读取必须为空。前次写入可见性是必要条件。", true},
		{"no_visibility_necessity", "第二次标记读取必须为空。无需看到前一次写入。", false},
		{"optional_assumption", "需满足：第二次标记读取为空；例如可以假设先前写入可见。", false},
		{"positive_boundary", "第二次标记读取必须为空。先前写入可见不是必要条件。", false},
		{"denial_inside_requirement_list", "需满足：第二次标记读取为空；先前写入可见性并非必要条件。", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := *c.Proposal
			d.Preconditions = tc.text
			witnesses, checks := replayAttemptQualityChecks(source, c, d)
			joined := strings.Join(checks, " ")
			wantMissing := tc.bad && !base
			if strings.Contains(joined, "BUSINESS_REPLAY_PRIOR_MARKER_VISIBILITY_NOT_NECESSARY:preconditions") != wantMissing ||
				strings.Contains(joined, replayConditionCode) {
				t.Fatalf("misclassified requirement: %q", joined)
			}
			if wantMissing && (len(witnesses) != 1 || witnesses[0].Field != "preconditions" || witnesses[0].TextDigest != Hash([]byte(d.Preconditions))) {
				t.Fatal("warning was not bound to preconditions")
			}
		})
	}
	report, served := replayLiveF9Source(t, path, recorded)
	if base && (report.Quality.Execution != "COMPLETE" || len(served) != 2) {
		t.Fatal("baseline does not reproduce the recorded false clearance")
	}
	if !base && (report.Quality.Execution != "COMPLETE" || len(served) != 2 ||
		report.Quality.BusinessChecks[0].ReplayPreconditions == nil) {
		t.Fatalf("host proof did not settle the earlier replay: %s %v", report.Quality.Execution, served)
	}
}
