package audit

import (
	"strings"
	"testing"
)

func TestF9Live039ReplayPreconditionsBinding(t *testing.T) {
	recorded, path, source := liveF9SourceFixture(t, "latest-replay")
	if recorded.RulesetVersion != "0.3.9" || len(recorded.Quality.BusinessChecks) != 1 || len(recorded.Quality.Calls) != 2 {
		t.Fatal("live fixture changed")
	}
	old := recorded.Quality.BusinessChecks[0]
	if old.Proposal == nil || !strings.Contains(old.Proposal.Preconditions, "顺序一致读视图") ||
		!strings.Contains(old.Proposal.Preconditions, "从未被标记") {
		t.Fatal("original model limitation not restored")
	}
	generated, served := replayLiveF9Source(t, path, recorded)
	if generated.Quality.Execution != "COMPLETE" || len(served) != 2 || len(generated.Quality.BusinessChecks) != 1 {
		t.Fatalf("expected source repair without a model retry: %s %v", generated.Quality.Execution, served)
	}
	newCheck := generated.Quality.BusinessChecks[0]
	binding := newCheck.ReplayPreconditions
	if binding == nil || Hash(JSON(newCheck.Proposal)) != Hash(JSON(old.Proposal)) ||
		binding.ModelDecisionSHA != Hash(JSON(old.Proposal)) || binding.SourceFactSHA != Hash(JSON(old.ReplayConditions)) ||
		newCheck.Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" {
		t.Fatal("model proposal, source fact or business decision link lost")
	}
	for _, clause := range []string{"两次调用使用相同", "读取的标记必须为空字符串", "错误均为 nil", "前一次标记的写入键与这次读取键不同", "无法据此确定写入历史", "未观测真实 SDK 执行"} {
		if !strings.Contains(binding.Rendered, clause) {
			t.Errorf("missing bounded condition %q", clause)
		}
	}
	md := Markdown(generated)
	if !strings.Contains(md, "程序核对的成立前提") || !strings.Contains(md, "无法据此确定写入历史") ||
		strings.Contains(md, "从未被标记") || strings.Contains(md, "顺序一致读视图") {
		t.Fatal("Markdown exposed replaced raw preconditions")
	}
	store := Store{Root: t.TempDir()}
	if err := store.Save(generated, source); err != nil {
		t.Fatal(err)
	}
	if restored, _, err := store.Load(generated.ID); err != nil || restored.Quality.BusinessChecks[0].ReplayPreconditions.Rendered != binding.Rendered {
		t.Fatalf("stored source proof was not revalidated: %v", err)
	}
	for _, test := range []struct {
		name   string
		tamper func(*BusinessCheck)
	}{
		{"rendered", func(c *BusinessCheck) { c.ReplayPreconditions.Rendered += " added claim" }},
		{"raw_decision", func(c *BusinessCheck) { c.Proposal.Preconditions += " changed input" }},
		{"source_fact", func(c *BusinessCheck) { c.ReplayConditions.RequiredCondition += " changed condition" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			copy, _, err := store.Load(generated.ID)
			if err != nil {
				t.Fatal(err)
			}
			test.tamper(&copy.Quality.BusinessChecks[0])
			if err := validateReplayPreconditions(source, copy); err == nil {
				t.Fatal("altered provenance accepted")
			}
		})
	}
	original := old
	original.Proposal, original.Status = nil, "SOURCE_ONLY"
	decision := *old.Proposal
	decision.EvidenceIDs = []string{"unknown-id"}
	blocked, err := applyBusinessReview(source, []BusinessCheck{original}, []BusinessDecision{decision}, recorded.Quality.SDK)
	if err == nil || blocked[0].Status != "UNRESOLVED" || blocked[0].ReplayPreconditions != nil {
		t.Fatal("source-bound field masked a separate evidence failure")
	}
}
