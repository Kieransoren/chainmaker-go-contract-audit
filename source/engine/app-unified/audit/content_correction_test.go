package audit

import (
	"bytes"
	"context"
	"testing"
)

func TestLocalContentCorrectionBindsSourceAndPreservesRawModelAndApprovalState(t *testing.T) {
	dir, _ := qualityFixture(t, "package p\nimport \"time\"\nfunc f()int64{return time.Now().Unix()}\n")
	store := Store{Root: t.TempDir()}
	original, e := Run(context.Background(), store, Request{Path: dir, Project: "local edit", Mode: "audit", Model: ModelConfig{Kind: "mock"}})
	if e != nil {
		t.Fatal(e)
	}
	_, before, _ := store.Load(original.ID)
	f := original.Findings[0]
	q := CorrectionRequest{FindingID: f.ID, Field: "preconditions", Text: "本地时间参与返回值时触发；修复未执行", Basis: "source order reviewed", Actor: "DEVELOPMENT_ASSISTANT", SourceDigest: original.SourceDigest}
	next, e := store.CorrectContent(original.ID, q)
	if e != nil {
		t.Fatal(e)
	}
	_, after, _ := store.Load(original.ID)
	if !bytes.Equal(before, after) || next.ID == original.ID || next.Supersedes != original.ID || len(next.ContentCorrections) != 1 {
		t.Fatal("old immutable report changed")
	}
	if next.Findings[0].Reason != f.Reason || next.Findings[0].Category != f.Category || next.Findings[0].Evidence != f.Evidence || next.Findings[0].Review != "UNREVIEWED" || next.Quality.Semantics != "UNREVIEWED" || next.Gate != "REVIEW_REQUIRED" {
		t.Fatal("local edit became approval or changed bindings")
	}
	if next.Quality.Candidates[0].Original.Preconditions != original.Quality.Candidates[0].Original.Preconditions {
		t.Fatal("raw candidate was overwritten")
	}
	if next.Quality.EffectScopePolicy != EffectScopePolicy || len(next.Quality.EffectScopes) != len(next.Findings) || next.Quality.EffectScopes[0].ID == original.Quality.EffectScopes[0].ID {
		t.Fatal("correction did not rebind scope")
	}
	loaded, _, err := store.Load(next.ID)
	if err != nil || loaded.Quality.EffectScopes[0].ProseSemantics != "UNVERIFIED" || loaded.Quality.EffectScopes[0].LedgerCommit != "NOT_OBSERVED" {
		t.Fatal("rebound correction failed reload or gained verification", err)
	}
	source, err := store.Source(next.ID)
	if err != nil || VerifyEffectScope(source, next.Findings[0], original.Quality.EffectScopes[0]) == nil {
		t.Fatal("old scope accepted for corrected text", err)
	}
	q.SourceDigest = "wrong"
	if _, e = store.CorrectContent(original.ID, q); e == nil {
		t.Fatal("wrong source accepted")
	}
	q.SourceDigest = original.SourceDigest
	q.Field = "category"
	if _, e = store.CorrectContent(original.ID, q); e == nil {
		t.Fatal("category changed through text editor")
	}
}
