package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const appManifest = "module app.example/service\ngo 1.18\nrequire (\n library.example/format v1.0.0\n " + storeRoleSDK + " " + earlySDKVersion + "\n)\nreplace library.example/format => ../sources/lib\n"

func graphFixture(t *testing.T, changes map[string]string) Snapshot {
	t.Helper()
	files := map[string]string{
		"service/go.mod":       appManifest,
		"service/go.sum":       storeRoleSDK + " " + earlySDKVersion + " " + earlySDKSum + "\n" + storeRoleSDK + " " + earlySDKVersion + "/go.mod " + earlySDKModSum + "\n",
		"service/cmd/main.go":  "package main\nimport f \"library.example/format\"\nfunc main(){ _ = f.Name() }\n",
		"sources/lib/go.mod":   "module library.example/format\ngo 1.18\n",
		"sources/lib/value.go": "package format\nfunc Name() string { return \"sample\" }\n",
	}
	for k, v := range changes {
		files[k] = v
	}
	root := t.TempDir()
	for name, body := range files {
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := SnapshotDir(root)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestModuleGraphResolvesOwnerAndReplacement(t *testing.T) {
	s := graphFixture(t, nil)
	views := packageViews(s)
	if len(views) != 2 || views[0].directory != "service/cmd" || views[1].directory != "sources/lib" {
		t.Fatalf("unexpected views: %v", len(views))
	}
	app, lib := views[0], views[1]
	if app.view.moduleContext == nil || lib.view.moduleContext == nil {
		t.Fatal("missing module binding")
	}
	edge := app.view.moduleContext.Imports
	if len(edge) != 1 || edge[0].Directory != "sources/lib" || edge[0].Owner != "sources/lib/go.mod" || edge[0].Replacement != "../sources/lib" || edge[0].Required != "v1.0.0" {
		t.Fatalf("wrong import: %+v", edge)
	}
	if app.view.moduleContext.EntryPath != "service/go.mod" || lib.view.moduleContext.OwnerPath != "sources/lib/go.mod" || lib.view.moduleContext.EntrySHA != app.view.moduleContext.EntrySHA {
		t.Fatal("owning and entry manifests were not distinguished")
	}
	if len(app.view.localCallUses) != 1 || app.view.localCallUses[0].Declaration.File != "sources/lib/value.go" {
		t.Fatalf("wrong source binding: %+v", app.view.localCallUses)
	}
	if ref := sdkReference(app.view); ref.DeclaredVersion != earlySDKVersion || ref.Status != "MODULE_DECLARED_SDK_INTERFACE_PINNED" || ref.Methods["Sender"] == "" {
		t.Fatalf("wrong SDK: %+v", ref)
	}
	if sdkReference(s).Status != "SDK_MULTIPLE_MODULES_NOT_VERIFIED" {
		t.Fatal("the root incorrectly acquired a single SDK")
	}
}

func TestModuleGraphRejectsUnboundLayouts(t *testing.T) {
	cases := map[string]map[string]string{
		"outside snapshot":            {"service/go.mod": strings.Replace(appManifest, "../sources/lib", "../../outside", 1)},
		"different module identity":   {"sources/lib/go.mod": "module other.example/lib\n"},
		"dependency version diverges": {"sources/lib/go.mod": "module library.example/format\nrequire " + storeRoleSDK + " v2.4.0\n"},
		"workspace":                   {"go.work": "go 1.18\nuse ./service\n"},
		"unselected sibling":          {"unused/go.mod": "module unused.example/lib\n", "unused/lib.go": "package unused\n"},
		"two entry modules":           {"sources/lib/value.go": "package main\nfunc main(){}\n"},
		"no entry point":              {"service/cmd/main.go": "package main\nfunc helper(){}\n"},
		"versioned replacement":       {"service/go.mod": strings.Replace(appManifest, "format =>", "format v1.0.0 =>", 1)},
		"duplicate identity":          {"unused/go.mod": "module library.example/format\n"},
		"shadowed import":             {"service/go.mod": appManifest + "require app.example/service/cmd v1.0.0\n"},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			if layoutFromSnapshot(graphFixture(t, change)) != nil {
				t.Fatal("accepted ambiguous module graph")
			}
		})
	}
}

func TestModuleGraphMissingChecksumRetainsUncertainty(t *testing.T) {
	s := graphFixture(t, map[string]string{"service/go.sum": "", "sources/lib/go.sum": storeRoleSDK + " " + earlySDKVersion + " " + earlySDKSum + "\n" + storeRoleSDK + " " + earlySDKVersion + "/go.mod " + earlySDKModSum + "\n"})
	p := packageViews(s)[0]
	if p.view.moduleContext == nil || p.view.localSDKInterface != nil || len(sdkReference(p.view).Methods) != 0 {
		t.Fatal("attributed another module's checksum to main")
	}
}
