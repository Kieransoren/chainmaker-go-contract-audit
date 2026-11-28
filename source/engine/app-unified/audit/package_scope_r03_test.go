package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestR03PackageLocalAnalysis(t *testing.T) {
	const policy = `{"protected_methods":{"refresh":"requireWriter"}}`
	source := strings.Replace(detectionFixture, "PLACE_GUARD",
		`if err := requireWriter(); err != nil { return sdk.Error("restricted") }`, 1)
	dir, _ := testDetectionSnapshot(t, source, policy, "v2.3.5")
	sub := filepath.Join(dir, "lib")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	// A second package can have the same declared name and helper names.
	library := `package example
import "time"
func requireWriter() error { return nil }
func unrelated() { _ = time.Now() }
`
	if err := os.WriteFile(filepath.Join(sub, "lib.go"), []byte(library), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := runUnified(context.Background(), Store{Root: t.TempDir()},
		Request{Path: dir, Project: "package-boundary", Mode: "audit", Model: ModelConfig{Kind: "off"}},
		func(context.Context, ModelConfig, string, interface{}, interface{}) (Usage, error) {
			t.Error("package-dependent model review dispatched")
			return Usage{}, errors.New("unexpected model request")
		})
	if err != nil {
		t.Fatal(err)
	}
	if r.Quality.SDK.DeclaredVersion != "v2.3.5" || r.Quality.SDK.Status != "DECLARED_VERSION_MATCH" ||
		r.Quality.Execution != "RULES_ONLY" || r.AIStatus != "OFF" || len(r.Quality.Packages) != 2 {
		t.Fatalf("unexpected package audit status: %s %s %+v", r.Quality.Execution, r.AIStatus, r.Quality.SDK)
	}
	if len(r.Quality.SecurityPaths) != 1 || r.Quality.SecurityPaths[0].Category != "CM-G07" ||
		r.Quality.SecurityPaths[0].SDKVersion != "v2.3.5" {
		t.Fatalf("root source path missing or using a foreign declaration: %+v", r.Quality.SecurityPaths)
	}
	if len(r.Findings) != 2 || r.Findings[1].Category != "CM-G01" || r.Findings[1].Evidence.File != "lib/lib.go" ||
		r.Findings[0].Category != "CM-G07" {
		t.Fatalf("unexpected package findings: %+v", r.Findings)
	}
	for _, scope := range r.Quality.EffectScopes {
		if scope.Dependency != nil || scope.SourceBinding != "VALIDATED_LOCATION_ONLY" {
			t.Fatalf("unexpected semantic statement for a deferred package: %+v", scope)
		}
	}
}

func TestR03RejectConflictingPackageDeclarations(t *testing.T) {
	dir, _ := testDetectionSnapshot(t, strings.Replace(detectionFixture, "PLACE_GUARD", "", 1), "", "v2.3.5")
	if err := os.WriteFile(filepath.Join(dir, "conflict.go"), []byte("package incompatible\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := Scan(s)
	if len(r.Diagnostics) != 1 || r.Diagnostics[0].Code != "MULTIPLE_PACKAGES" || len(r.SecurityPaths) != 0 {
		t.Fatalf("invalid Go package should not produce a verified path: %+v", r)
	}
}

func TestR03SDKReferenceAndHistoricalScope(t *testing.T) {
	dir, s := testDetectionSnapshot(t, `package example
import "time"
func check(){ _=time.Now() }
`, "", "v2.3.5")
	// testDetectionSnapshot prepends an unused import only for grouped imports.
	unverified := sdkReference(s)
	if unverified.Status != "DECLARED_VERSION_NOT_AVAILABLE" {
		t.Fatal("an existing semantic proof could inherit the new method signatures")
	}
	ref := detectionSDK(unverified)
	if ref.InterfaceSHA != "b92a07886ff5b884677ae3171c245aa7b4c58c60ddaee58fb58129da46f1765f" ||
		ref.Methods["GetCreatorPk"] != "GetCreatorPk() (string, error)" {
		t.Fatalf("unverified SDK reference: %+v", ref)
	}
	if reports := sdkTextChecks(s, "sdk.Bulletproofs", ref); len(reports) != 0 {
		t.Fatalf("known v2.3.5 symbol was rejected: %v", reports)
	}
	finding := Scan(s).Findings[0]
	old := s
	old.legacySDKReferenceR03 = true
	historical := Report{RulesetVersion: "0.5.0-detection-r02", SourceDigest: s.Digest, Findings: []Finding{finding},
		Quality: &QualityReport{EffectScopePolicy: EffectScopePolicy, EffectScopes: []*EffectScope{sourceEffectScope(old, finding)}}}
	if err := validateReportEffectScopes(s, historical); err != nil {
		t.Fatalf("old evidence failed against old reference: %v", err)
	}
	historical.Quality.EffectScopes[0].SDKReferenceSHA = Hash(JSON(ref))
	if err := validateReportEffectScopes(s, historical); err == nil {
		t.Fatal("new method reference could relabel the old evidence")
	}

	sub := filepath.Join(dir, "separate")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "go.mod"), []byte("module other\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if unknown := sdkReference(s); unknown.Status != "SDK_MULTIPLE_MODULES_NOT_VERIFIED" || len(unknown.Methods) != 0 {
		t.Fatalf("nested module borrowed root SDK: %+v", unknown)
	}
}
