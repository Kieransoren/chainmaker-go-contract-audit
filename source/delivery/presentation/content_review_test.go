package presentation

import (
	"byns/audit/audit"
	"byns/delivery/review"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func contentReport(t *testing.T) (audit.Store, audit.Report, []byte) {
	t.Helper()
	source := t.TempDir()
	os.WriteFile(filepath.Join(source, "main.go"), []byte("package p\nimport \"time\"\nfunc f()int64{return time.Now().Unix()}\n"), 0600)
	store := audit.Store{Root: t.TempDir()}
	r, e := audit.Run(context.Background(), store, audit.Request{Path: source, Project: "local content rendering", Mode: "audit", Model: audit.ModelConfig{Kind: "mock"}})
	if e != nil || len(r.Findings) == 0 {
		t.Fatal(e)
	}
	// Owned presentation control: expose syntactically accepted prose before the
	// new local content assessment. This is not a recorded real-model result.
	snapshot, e := store.Source(r.ID)
	if e != nil {
		t.Fatal(e)
	}
	r.ID = audit.NewID()
	for i := range r.Quality.Candidates {
		r.Quality.Candidates[i].Disposition = "accept"
		r.Quality.Candidates[i].Checks = nil
		r.Quality.Candidates[i].ClaimsStatus = "NOT_APPLICABLE"
		r.Quality.Candidates[i].TransferClaimsStatus = "NOT_APPLICABLE"
	}
	if e = store.Save(r, snapshot); e != nil {
		t.Fatal(e)
	}
	_, raw, _ := store.Load(r.ID)
	return store, r, raw
}
func TestContentReviewCurrentProjectionAndVersionedExports(t *testing.T) {
	store, r, raw := contentReport(t)
	before, e := Ensure(store, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	draft, e := Reading(store, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if reason := r.Findings[0].Reason; reason == "" || draft.Report.Findings[0].Reason != reason {
		t.Fatal("fixture reason already absent from the current draft")
	}
	q, e := review.Template(store, r.ID, "DEVELOPMENT_ASSISTANT")
	if e != nil {
		t.Fatal(e)
	}
	q.Notes = "source-bound fixture review"
	for i := range q.Fields {
		q.Fields[i].Decision = "SUPPORTED_WITH_LIMITS"
		q.Fields[i].Notes = "source scoped, no executed patch"
		if q.Fields[i].Path == "/findings/0/reason" || strings.HasPrefix(q.Fields[i].Path, "/quality/candidates/") {
			q.Fields[i].Decision = "REVISE"
			q.Fields[i].Notes = "explanation needs source condition"
		}
	}
	state, e := review.Write(store, r.ID, q)
	if e != nil {
		t.Fatal(e)
	}
	after, e := Ensure(store, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if after.Path == before.Path || after.Record.ContentReviewID != state.Record.ReviewID || after.Record.ContentReviewSHA != state.RecordSHA || after.Record.ContentReviewStatus != "REVISE" {
		t.Fatal("review not bound to derived export")
	}
	current := strings.Split(string(after.Markdown), "## 未通过门禁的模型文字")[0]
	if strings.Contains(current, r.Findings[0].Reason) || !strings.Contains(current, "内容需修订") || !strings.Contains(string(after.Markdown), r.Findings[0].Reason) {
		t.Fatal("rejected prose not isolated/preserved")
	}
	old, _ := os.ReadFile(before.Path)
	_, now, _ := store.Load(r.ID)
	if !bytes.Equal(old, before.Markdown) || !bytes.Equal(raw, now) {
		t.Fatal("prior artifact rewritten")
	}
	data, e := Reading(store, r.ID)
	if e != nil || data.Original.Findings[0].Reason != r.Findings[0].Reason || data.Report.Findings[0].Reason == r.Findings[0].Reason || data.RawSHA != audit.Hash(raw) {
		t.Fatal("raw/projected layers confused", e)
	}
}
func TestContentReviewCannotOverrideMachineIsolationAndDoesNotSurviveEdit(t *testing.T) {
	store, r, _ := contentReport(t)
	q, e := review.Template(store, r.ID, "DEVELOPMENT_ASSISTANT")
	if e != nil {
		t.Fatal(e)
	}
	q.Notes = "source-only review"
	for i := range q.Fields {
		q.Fields[i].Decision = "SUPPORTED_WITH_LIMITS"
		q.Fields[i].Notes = "source only"
	}
	state, e := review.Write(store, r.ID, q)
	if e != nil {
		t.Fatal(e)
	}
	blocked := r
	blocked.Quality = func() *audit.QualityReport {
		var copy audit.Report
		audit.DecodeReport(audit.JSON(r), &copy)
		return copy.Quality
	}()
	blocked.Quality.Candidates[0].Disposition = "unresolved"
	blocked.Quality.Candidates[0].Checks = []string{"LOCAL_NEGATIVE_CONTROL"}
	projected, _ := reviewedProjection(blocked, state)
	if projected.Findings[0].Reason != pendingProse {
		t.Fatal("local review bypassed machine gate")
	}
	next, e := store.CorrectContent(r.ID, audit.CorrectionRequest{FindingID: r.Findings[0].ID, Field: "reason", Text: "new current reason", Basis: "source inspected", Actor: "DEVELOPMENT_ASSISTANT", SourceDigest: r.SourceDigest})
	if e != nil {
		t.Fatal(e)
	}
	nextState, e := review.Inspect(store, next.ID)
	if e != nil || nextState.Status != "NOT_REVIEWED" || nextState.Record != nil {
		t.Fatal("stale approval propagated", e)
	}
	if _, e = review.Write(store, next.ID, q); e == nil {
		t.Fatal("old review accepted for edited report")
	}
}
func TestContentReviewCorruptRecordBlocksNewReading(t *testing.T) {
	store, r, _ := contentReport(t)
	q, e := review.Template(store, r.ID, "DEVELOPMENT_ASSISTANT")
	if e != nil {
		t.Fatal(e)
	}
	q.Notes = "bound local review"
	if _, e = review.Write(store, r.ID, q); e != nil {
		t.Fatal(e)
	}
	dir, _ := store.Dir(r.ID)
	files, _ := filepath.Glob(filepath.Join(dir, "content-review-*.json"))
	os.WriteFile(files[0], []byte("{}"), 0600)
	if _, e = Ensure(store, r.ID); e == nil {
		t.Fatal("invalid review fell back to unreviewed export")
	}
	if _, e = Reading(store, r.ID); e == nil {
		t.Fatal("invalid review exposed current prose")
	}
}
