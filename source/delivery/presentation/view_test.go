package presentation

import (
	"byns/audit/audit"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func fixture(t *testing.T) (audit.Store, audit.Report, []byte, []byte) {
	t.Helper()
	store := audit.Store{Root: filepath.Join(t.TempDir(), "reports")}
	manifest := audit.Manifest{}
	r := audit.Report{ID: strings.Repeat("a", 32), Schema: audit.SchemaVersion, Revision: 2, Parent: strings.Repeat("b", 32), Supersedes: strings.Repeat("c", 32), Project: "reading view", BusinessVersion: "v2", Engine: audit.UnifiedVersion, DeliveryBuild: audit.DeliveryBuild, EngineDigest: audit.EngineDigest(), SourceDigest: audit.Hash(audit.JSON(manifest)), Manifest: manifest, RuleDigest: audit.RuleDigest(), Mode: "audit", AIStatus: "OFF", Gate: "REVIEW_REQUIRED", Quality: &audit.QualityReport{Execution: "RULES_ONLY", Semantics: "UNREVIEWED", FixVerification: "NOT_TESTED"}}
	if e := store.Save(r, audit.Snapshot{Manifest: manifest}); e != nil {
		t.Fatal(e)
	}
	dir, _ := store.Dir(r.ID)
	raw, _ := os.ReadFile(filepath.Join(dir, "report.json"))
	md, _ := os.ReadFile(filepath.Join(dir, "report.md"))
	return store, r, raw, md
}
func TestConcurrentExportsConvergeWithoutChangingRawArtifacts(t *testing.T) {
	store, r, raw, md := fixture(t)
	var wg sync.WaitGroup
	errors := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, e := Ensure(store, r.ID); errors <- e }()
	}
	wg.Wait()
	close(errors)
	for e := range errors {
		if e != nil {
			t.Fatal(e)
		}
	}
	v, e := Ensure(store, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	dir, _ := store.Dir(r.ID)
	rawNow, _ := os.ReadFile(filepath.Join(dir, "report.json"))
	mdNow, _ := os.ReadFile(filepath.Join(dir, "report.md"))
	if !bytes.Equal(raw, rawNow) || !bytes.Equal(md, mdNow) {
		t.Fatal("original artifact changed")
	}
	if v.Record.ReportSHA != audit.Hash(raw) || v.Record.MarkdownSHA != audit.Hash(v.Markdown) || !strings.Contains(string(v.Markdown), "父报告 ID："+r.Parent) || !strings.Contains(string(v.Markdown), "替代报告 ID："+r.Supersedes) {
		t.Fatal("lineage not bound")
	}
}
func TestReadingViewConflictDoesNotRewriteOrPromoteReport(t *testing.T) {
	store, r, raw, md := fixture(t)
	v, e := Ensure(store, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(v.Path, []byte("changed view"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = Ensure(store, r.ID); e == nil {
		t.Fatal("conflict accepted")
	}
	changed, _ := os.ReadFile(v.Path)
	if string(changed) != "changed view" {
		t.Fatal("view overwritten")
	}
	dir, _ := store.Dir(r.ID)
	now, _ := os.ReadFile(filepath.Join(dir, "report.json"))
	native, _ := os.ReadFile(filepath.Join(dir, "report.md"))
	if !bytes.Equal(now, raw) || !bytes.Equal(native, md) {
		t.Fatal("raw report modified")
	}
}
func TestMissingViewManifestCanResumeWithoutReauditing(t *testing.T) {
	store, r, raw, _ := fixture(t)
	v, e := Ensure(store, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(v.ManifestPath); e != nil {
		t.Fatal(e)
	}
	again, e := Ensure(store, r.ID)
	if e != nil || !bytes.Equal(v.Markdown, again.Markdown) {
		t.Fatal("resume failed", e)
	}
	if again.Record.ReportSHA != audit.Hash(raw) {
		t.Fatal("resume changed report binding")
	}
}
func TestLinkedViewAndInvalidReportIDAreRejected(t *testing.T) {
	store, r, _, _ := fixture(t)
	dir, _ := store.Dir(r.ID)
	target := filepath.Join(t.TempDir(), "untouched.md")
	os.WriteFile(target, []byte("keep"), 0600)
	if e := os.Symlink(target, filepath.Join(dir, viewFilePrefix+"unreviewed.md")); e != nil {
		t.Fatal(e)
	}
	if _, e := Ensure(store, r.ID); e == nil {
		t.Fatal("linked output accepted")
	}
	if _, e := Ensure(store, "../elsewhere"); e == nil {
		t.Fatal("invalid report ID accepted")
	}
	b, _ := os.ReadFile(target)
	if string(b) != "keep" {
		t.Fatal("external output modified")
	}
}

func TestOfflineAuditReadingKeepsOriginalRuleText(t *testing.T) {
	store := audit.Store{Root: t.TempDir()}
	input := t.TempDir()
	if err := os.WriteFile(filepath.Join(input, "main.go"), []byte("package p\nimport \"time\"\nfunc f() time.Time { return time.Now() }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := audit.Run(context.Background(), store, audit.Request{Path: input, Project: "static reading",
		Mode: "audit", Model: audit.ModelConfig{Kind: "off"}})
	if err != nil || len(r.Findings) != 1 || r.Quality == nil || len(r.Quality.Candidates) != 1 {
		t.Fatalf("missing candidate: %v", err)
	}
	finding := r.Findings[0]
	dir, err := store.Dir(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	oldView := filepath.Join(dir, "report-view-v4-unreviewed.md")
	if err := os.WriteFile(oldView, []byte("previous reading view"), 0600); err != nil {
		t.Fatal(err)
	}
	view, err := Ensure(store, r.ID)
	if err != nil || !strings.Contains(string(view.Markdown), finding.Reason) ||
		strings.Contains(string(view.Markdown), pendingProse) {
		t.Fatalf("static Markdown did not retain its explanation: %v", err)
	}
	old, err := os.ReadFile(oldView)
	if err != nil || string(old) != "previous reading view" {
		t.Fatal("old reading view was overwritten")
	}
	data, err := Reading(store, r.ID)
	if err != nil || len(data.ReadableFindings) != 1 || data.ReadableFindings[0] != finding.ID ||
		data.Report.Findings[0].Suggestion != finding.Suggestion {
		t.Fatalf("static rule text did not reach the browser: %v", err)
	}
	revised, err := store.CorrectContent(r.ID, audit.CorrectionRequest{FindingID: finding.ID, Field: "reason",
		Text: "已核对时间来源", Basis: "核对本地合成示例", Actor: "LOCAL_OPERATOR", SourceDigest: r.SourceDigest})
	if err != nil {
		t.Fatal(err)
	}
	data, err = Reading(store, revised.ID)
	if err != nil || data.Report.Findings[0].Reason != "已核对时间来源" {
		t.Fatalf("the manual correction did not reach the browser: %v", err)
	}
	r.Quality.Candidates[0].Proposal = &audit.ReviewDecision{}
	filtered, _ := readingProjection(r)
	if filtered.Findings[0].Reason != pendingProse {
		t.Fatal("an unresolved model proposal weakened the presentation gate")
	}
}
