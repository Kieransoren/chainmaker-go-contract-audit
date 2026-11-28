package presentation

import (
	"byns/audit/audit"
	"bytes"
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
	if e := os.Symlink(target, filepath.Join(dir, "report-view-v4-unreviewed.md")); e != nil {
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
