package presentation

import (
	"byns/audit/audit"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEditorialAttributionAndLegacyExportsRemainSeparate(t *testing.T) {
	store, r, raw, native := fixture(t)
	dir, _ := store.Dir(r.ID)
	legacy := []byte("frozen old v2 export")
	os.WriteFile(filepath.Join(dir, "report-view-v2.md"), legacy, 0600)
	os.WriteFile(filepath.Join(dir, "report-view-v2.json"), []byte("old metadata"), 0600)
	v, err := Ensure(store, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(v.Path) != "report-view-v4-unreviewed.md" {
		t.Fatal("reused old export name")
	}
	old, _ := os.ReadFile(filepath.Join(dir, "report-view-v2.md"))
	now, _ := os.ReadFile(filepath.Join(dir, "report.json"))
	md, _ := os.ReadFile(filepath.Join(dir, "report.md"))
	if !bytes.Equal(old, legacy) || !bytes.Equal(raw, now) || !bytes.Equal(native, md) {
		t.Fatal("rewrote frozen evidence")
	}
	if strings.Contains(string(v.Markdown), "本地文字修订") {
		t.Fatal("unedited report attributed as edited")
	}
	r.ContentCorrections = []audit.ContentCorrection{{Target: "finding<one>", Field: "reason", Before: "unreviewed old prose", After: "new prose", Actor: "DEVELOPMENT_ASSISTANT", At: "2026-11-10"}, {Target: "candidate-1", Field: "basis", Actor: "LOCAL_OPERATOR", At: "2026-11-10"}}
	view := Render(r, audit.Hash(raw))
	for _, want := range []string{"本地文字修订：2 处", "文字修订作者：DEVELOPMENT_ASSISTANT", "文字修订作者：LOCAL_OPERATOR", "finding&lt;one&gt; / reason", "不计作新增模型审计或自动通过"} {
		if !strings.Contains(view, want) {
			t.Fatal("missing editorial provenance", want)
		}
	}
	if strings.Contains(view, "unreviewed old prose") || strings.Contains(view, "finding<one>") {
		t.Fatal("history promoted or metadata unescaped")
	}
}
