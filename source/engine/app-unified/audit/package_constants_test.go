package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestR05CrossPackageEntryConstantAndReportBinding(t *testing.T) {
	code := strings.Replace(detectionFixture, "PLACE_GUARD", "", 1)
	code = strings.Replace(code, "import (", "import (\n\troutes \"example/entry\"", 1)
	code = strings.Replace(code, `case "refresh":`, "case routes.Refresh:", 1)
	dir, _ := testDetectionSnapshot(t, code, "", "v2.3.4")
	sub := filepath.Join(dir, "entry")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "names.go"), []byte("package labels\nconst Refresh = \"refresh\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	source, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	paths := Scan(source).SecurityPaths
	if len(paths) != 1 || paths[0].Entry != "refresh" || paths[0].EntryBindingID == "" {
		t.Fatalf("bound route missing from static entry: %+v", paths)
	}
	store := Store{Root: t.TempDir()}
	r, err := Run(context.Background(), store, Request{Path: dir, Project: "entry-constant", Mode: "audit", Model: ModelConfig{Kind: "off"}})
	if err != nil || len(r.Quality.Packages) != 2 || r.AnalysisStatus != "PATTERN_SCAN_COMPLETE" {
		t.Fatalf("unexpected report or error: %v / %s", err, r.AnalysisStatus)
	}
	root := r.Quality.Packages[0]
	if len(root.Bindings) != 1 || len(root.Unresolved) != 0 || !strings.EqualFold(root.Bindings[0].Kind, "ENTRY_SWITCH_CASE") {
		t.Fatalf("binding is missing or differently scoped: %+v", root)
	}
	b := root.Bindings[0]
	if b.Import.Quote != `routes "example/entry"` || b.Use.Quote != "routes.Refresh" ||
		b.Declaration.File != "entry/names.go" || b.Declaration.Quote != `Refresh = "refresh"` ||
		r.Quality.SecurityPaths[0].EntryBindingID != b.ID {
		t.Fatalf("entry was not tied to exact source: %+v", b)
	}
	if _, _, err := store.Load(r.ID); err != nil {
		t.Fatal(err)
	}
	r.Quality.Packages[0].Bindings[0].Value = "stale"
	if err := validateReportEffectScopes(source, r); err == nil {
		t.Fatal("mismatched declaration was accepted")
	}
	code = strings.Replace(code, "InvokeContract(method string) protogo.Response", "InvokeContract(method string) (result protogo.Response)", 1)
	code = strings.Replace(code, "import (", "import (\n\t\"errors\"", 1)
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
	named, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	labels := packageViews(named)[0].bindings
	if len(labels) != 1 || labels[0].Kind != "ENTRY_SWITCH_CASE" {
		t.Fatalf("entry label with a named response was not classified: %+v", labels)
	}
}

func TestR05ConditionalConstantsAndPackageInitializationRemainOpen(t *testing.T) {
	tests := []struct {
		name, file, body string
		bound            bool
	}{
		{"build tag", "label.go", "//go:build testing\n\npackage labels\nconst Method = \"go\"\n", false},
		{"platform file", "label_linux.go", "package labels\nconst Method = \"go\"\n", false},
		{"computed value", "label.go", "package labels\nconst Method = \"g\" + \"o\"\n", false},
		{"initialization", "label.go", "package labels\nconst Method = \"go\"\nvar Enabled = true\n", true},
		{"conflicting identifier", "label.go", "package labels\nconst Method = \"go\"\nvar Method = \"other\"\n", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			sub := filepath.Join(dir, "lib")
			if err := os.Mkdir(sub, 0700); err != nil {
				t.Fatal(err)
			}
			for name, code := range map[string]string{
				"go.mod": "module example\ngo 1.18\n", "main.go": "package main\nimport \"example/lib\"\nvar Route = labels.Method\n",
				"lib/" + tt.file: tt.body,
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(code), 0600); err != nil {
					t.Fatal(err)
				}
			}
			source, err := SnapshotDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			root := packageViewsForRules(source, legacyDetectionRulesR69)[0]
			if (len(root.bindings) == 1) != tt.bound || len(root.unresolved) != 1 || root.unresolved[0] != "lib" {
				t.Fatalf("unexpected import resolution: %+v", root)
			}
		})
	}
}
