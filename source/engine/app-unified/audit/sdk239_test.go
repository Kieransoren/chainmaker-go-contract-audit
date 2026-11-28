package audit

import (
	"strings"
	"testing"
)

func TestSDK239PinnedInterface(t *testing.T) {
	const dep = storeRoleSDK + " v2.3.9"
	const require = "require " + dep + "\n"
	const sums = dep + " " + sdkModule239Sum + "\n" + dep + "/go.mod " + sdkGoMod239Sum + "\n"
	for _, tc := range []struct {
		name, directives, sums, extra string
		match                         bool
	}{
		{"exact direct", require, sums, "", true},
		{"exact block", "require (\n" + dep + " // indirect\n)\n", sums, "", true},
		{"wrong module", require, strings.Replace(sums, sdkModule239Sum, "h1:other", 1), "", false},
		{"wrong metadata", require, strings.Replace(sums, sdkGoMod239Sum, "h1:other", 1), "", false},
		{"missing metadata", require, strings.SplitN(sums, "\n", 2)[0], "", false},
		{"repeated sum", require, sums + sums, "", false},
		{"alternate version", require + "require " + storeRoleSDK + " v2.4.0\n", sums, "", false},
		{"exclude block", "exclude (\n" + dep + "\n)\n", sums, "", false},
		{"excluded requirement", require + "exclude " + dep + "\n", sums, "", false},
		{"replaced", require + "replace " + storeRoleSDK + " => ./local\n", sums, "", false},
		{"duplicate module", "module other\n" + require, sums, "", false},
		{"workspace", require, sums, "go.work", false},
		{"nested module", require, sums, "sub/go.mod", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Snapshot{}
			s.Manifest.Files = []File{
				{Path: "go.mod", Data: []byte("module example.org/status\ngo 1.18\n" + tc.directives)},
				{Path: "go.sum", Data: []byte(tc.sums)},
				{Path: "main.go", Data: []byte("package main\n")},
				{Path: "sub/status.go", Data: []byte("package sub\n")},
			}
			if tc.extra != "" {
				s.Manifest.Files = append(s.Manifest.Files, File{Path: tc.extra, Data: []byte("module local\n")})
			}
			ref := detectionSDKForSnapshot(s)
			if (ref.Status == "DECLARED_VERSION_MATCH") != tc.match || (packageSDKInterface(s) != nil) != tc.match {
				t.Fatalf("unexpected version binding: %s", ref.Status)
			}
			for _, pkg := range packageViewsForRules(s, RuleVersion) {
				if (detectionSDKForSnapshot(pkg.view).Status == "DECLARED_VERSION_MATCH") != tc.match {
					t.Fatalf("package %s disagrees on SDK identity", pkg.directory)
				}
			}
			if detectionSDKForRules(s, legacyDetectionRulesR26).Status == "DECLARED_VERSION_MATCH" ||
				packageSDKInterfaceForRules(s, legacyDetectionRulesR26) != nil {
				t.Fatal("v2.3.9 binding changed an archived ruleset")
			}
			if tc.match && (ref.InterfaceSHA != sdkInterface240SHA || ref.Methods["EmitEvent"] == "" ||
				!sdkHasStringErrorHelper(ref) || pinnedReentrySourceProfile(s, ref).visibility != "") {
				t.Fatal("source signature, typed helper or runtime scope changed")
			}
		})
	}
}
