package audit

import (
	"reflect"
	"testing"
)

func TestDeclarationDiscoveryScope(t *testing.T) {
	sdk := &PackageSDKInterface{Version: "v2.3.9", InterfaceSHA: sdkInterface240SHA, Methods: map[string]string{"Example": "Example()"}}
	for _, tc := range []struct {
		name, code string
		want       bool
	}{
		{"types and constants", "type ID int\nconst Kind ID = iota\ntype I interface { Work(ID) error }", true},
		{"parameters are declarations", "type Fn func(string) error", true},
		{"package variable", "var Global = 1", false},
		{"function with body", "func Work() int { return 1 }", false},
		{"external declaration", "func Work() int", false},
		{"type and mutable value", "type ID int\nvar State ID", false},
		{"initialization", "type ID int\nfunc init() {}", false},
		{"empty", "", false},
		{"blank import", "import _ \"example.org/other\"\ntype ID int", false},
		{"dot import", "import . \"example.org/other\"\ntype ID int", false},
		{"call in constant", "const N = len(\"hello\")", false},
		{"call in type", "type T [len(\"x\")]int", false},
		{"directive", "//go:generate echo ignored\ntype ID int", false},
		{"invalid", "type ID {", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "package sample\n" + tc.code + "\n"
			s := Snapshot{localSDKInterface: sdk}
			s.Manifest.Files = []File{{Path: "a.go", Data: []byte(source)}, {Path: "b.go", Data: []byte("package sample\n")}}
			input := map[string]interface{}{"files": source, "business_policy": "original"}
			p, v := declarationDiscoveryContext(s, "discovery", "inspect", input, 30000)
			m := v.(map[string]interface{})
			if _, known := m["host_package_declarations"]; known != tc.want || len(input) != 2 || m["files"] != source || m["business_policy"] != "original" {
				t.Fatalf("unexpected discovery context: %v", m)
			}
			oldPrompt, old := addLocalPackageContext(s, "inspect", input, 30000)
			if tc.want {
				scope := m["host_package_declarations"].(declarationScope)
				if scope.Files != 2 || p != "inspect"+packageDeclarationPrompt ||
					m["pinned_sdk_interface"] != nil || m["sdk_source_identity"].(map[string]string)["interface_sha256"] != sdkInterface240SHA {
					t.Fatal("scope, instruction or SDK identity mismatch")
				}
			} else if p != oldPrompt || !reflect.DeepEqual(m, old) {
				t.Fatal("changed executable/ambiguous-package request")
			}
			p, v = declarationDiscoveryContext(s, "candidate_review", "inspect", input, 30000)
			if p != oldPrompt || !reflect.DeepEqual(v, old) {
				t.Fatal("candidate review was altered")
			}
		})
	}
}

func TestDeclarationDiscoveryAcrossFiles(t *testing.T) {
	for _, file := range []File{
		{Path: "b.go", Data: []byte("package p\nfunc realWork() {}")},
		{Path: "b.go", Data: []byte("package other\ntype X int")},
		{Path: "b_linux.go", Data: []byte("package p\ntype X int")},
	} {
		s := Snapshot{}
		s.Manifest.Files = []File{{Path: "a.go", Data: []byte("package p\ntype Rec struct { Name string }")}, file}
		if _, known := packageDeclarationScope(s); known {
			t.Fatal("a second file should prevent this scope")
		}
	}
}
