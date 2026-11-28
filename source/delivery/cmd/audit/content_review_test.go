package main

import (
	"byns/audit/audit"
	"byns/delivery/review"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestContentReviewCLIUsesSameStoreAndNewTextNeedsNewReview(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, ".audit-project"), []byte("owned content review CLI"), 0600)
	t.Setenv("AUDIT_PROJECT_ROOT", root)
	source := filepath.Join(root, "source")
	os.Mkdir(source, 0700)
	os.WriteFile(filepath.Join(source, "main.go"), []byte("package p\nimport \"time\"\nfunc f()int64{return time.Now().Unix()}\n"), 0600)
	store := audit.Store{Root: filepath.Join(root, "outputs/runs")}
	r, e := audit.Run(context.Background(), store, audit.Request{Path: source, Project: "CLI review fixture", Mode: "audit", Model: audit.ModelConfig{Kind: "mock"}})
	if e != nil {
		t.Fatal(e)
	}
	code, raw := invokeCorrectionCLI(t, "content-review-template", "--id", r.ID, "--actor", "DEVELOPMENT_ASSISTANT")
	var q review.Request
	if code != 0 || json.Unmarshal(raw, &q) != nil {
		t.Fatal(code, string(raw))
	}
	q.Notes = "source-bound CLI field review"
	for i := range q.Fields {
		q.Fields[i].Decision = "SUPPORTED_WITH_LIMITS"
		q.Fields[i].Notes = "source scope only"
	}
	q.Fields[0].Decision = "REVISE"
	file := filepath.Join(root, "review.json")
	os.WriteFile(file, audit.JSON(q), 0600)
	if code, raw = invokeCorrectionCLI(t, "content-review", "--id", r.ID, "--file", file); code != 0 {
		t.Fatal(code, string(raw))
	}
	state, e := review.Inspect(store, r.ID)
	if e != nil || state.Status != "REVISE" {
		t.Fatal(e, state)
	}
	if code, _ = invokeCorrectionCLI(t, "content-review", "--id", r.ID, "--file", file); code != 4 {
		t.Fatal("duplicate stale CLI review accepted")
	}
	code, raw = invokeCorrectionCLI(t, "content-review", "--id", r.ID)
	var observed review.State
	if code != 0 || json.Unmarshal(raw, &observed) != nil || observed.Record.ReviewID != state.Record.ReviewID {
		t.Fatal("CLI read/store disagree")
	}
	next, e := store.CorrectContent(r.ID, audit.CorrectionRequest{FindingID: r.Findings[0].ID, Field: "reason", Text: "corrected current reason", Basis: "source reviewed", Actor: "DEVELOPMENT_ASSISTANT", SourceDigest: r.SourceDigest})
	if e != nil {
		t.Fatal(e)
	}
	child, e := review.Inspect(store, next.ID)
	if e != nil || child.Status != "NOT_REVIEWED" {
		t.Fatal("stale content review carried to new report", e)
	}
}
