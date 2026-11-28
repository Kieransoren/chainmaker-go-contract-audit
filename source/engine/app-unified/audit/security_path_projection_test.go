package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestR17SecurityPathProjectionRejectsOmissions(t *testing.T) {
	fixture := strings.NewReplacer(
		"PLACE_GUARD", `if err := requireWriter(); err != nil { return sdk.Error("restricted") }`,
		"GetSenderAddr()", "Sender()",
		`if address != "catalog-owner"`, `owner, err := sdk.Instance.GetState("owners", "record")
		if err != nil { return err }
		if address != owner`,
	).Replace(detectionFixture)
	dir, source := testDetectionSnapshot(t, fixture, `{"protected_methods":{"refresh":"requireWriter"}}`, "v2.3.4")
	store := Store{Root: t.TempDir()}
	baseline, err := runUnified(context.Background(), store, Request{
		Path: dir, Project: "security path integrity", Mode: "audit", Model: ModelConfig{Kind: "off"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(baseline.Quality.SecurityPaths) != 2 || baseline.Quality.Execution != "RULES_ONLY" {
		t.Fatalf("fixture did not produce both source paths: %+v", baseline.Quality.SecurityPaths)
	}
	mutations := []struct {
		name, expected string
		change         func(*Report)
	}{
		{"missing-authority", "SECURITY_PATH_PROJECTION_INVALID", func(r *Report) {
			for _, row := range r.Quality.SecurityPaths {
				if row.Category == "CM-G07" {
					r.Quality.SecurityPaths = []SecurityPath{row}
					return
				}
			}
		}},
		{"missing-all-paths-and-findings", "SECURITY_PATH_PROJECTION_INVALID", func(r *Report) {
			r.Quality.SecurityPaths, r.Quality.EffectScopes, r.Findings = nil, nil, nil
		}},
		{"missing-quality", "AUDIT_QUALITY_REPORT_MISSING", func(r *Report) { r.Quality = nil }},
	}
	reportDir, err := store.Dir(baseline.ID)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(reportDir, "report.json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range mutations {
		t.Run(tt.name, func(t *testing.T) {
			var edited Report
			if err := DecodeReport(original, &edited); err != nil {
				t.Fatal(err)
			}
			tt.change(&edited)
			if err := validateReportEffectScopes(source, edited); err == nil || !strings.Contains(err.Error(), tt.expected) {
				t.Fatalf("source validation accepted a deletion: %v", err)
			}
			if err := AtomicWrite(path, JSON(edited)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := store.Load(edited.ID); err == nil || !strings.Contains(err.Error(), tt.expected) {
				t.Fatalf("stored deletion was accepted: %v", err)
			}
		})
	}
	if err := AtomicWrite(path, original); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Load(baseline.ID); err != nil {
		t.Fatal(err)
	}
	var early Report
	if err := DecodeReport(original, &early); err != nil {
		t.Fatal(err)
	}
	early.Quality.Execution, early.AnalysisStatus = "PARTIAL", "PARTIAL"
	early.Quality.Stages = []QualityStage{{Name: "snapshot", Status: "COMPLETE"}}
	early.Quality.SecurityPaths, early.Quality.EffectScopes, early.Findings = nil, nil, nil
	if err := validateReportEffectScopes(source, early); err != nil {
		t.Fatalf("legitimate interruption before scanning rejected: %v", err)
	}
	early.Quality.Stages = append(early.Quality.Stages, QualityStage{Name: "static", Status: "COMPLETE"})
	if err := validateReportEffectScopes(source, early); err == nil || !strings.Contains(err.Error(), "SECURITY_PATH_PROJECTION_INVALID") {
		t.Fatalf("deletion after static completion was accepted: %v", err)
	}
}

func TestR17PackageProjectionRejectsConsistentChildAndParentDeletion(t *testing.T) {
	source := strings.Replace(detectionFixture, "PLACE_GUARD", "", 1)
	dir, _ := testDetectionSnapshot(t, source, "", "v2.3.4")
	sub := filepath.Join(dir, "lib")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "value.go"), []byte("package lib\nconst Value = 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	snapshot, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	store := Store{Root: t.TempDir()}
	r, err := runUnified(context.Background(), store, Request{
		Path: dir, Project: "module security paths", Mode: "audit", Model: ModelConfig{Kind: "off"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Quality.Packages) != 2 || len(r.Quality.SecurityPaths) != 1 {
		t.Fatalf("fixture did not produce a package path: %+v", r.Quality.Packages)
	}
	r.Quality.SecurityPaths = nil
	for i := range r.Quality.Packages {
		r.Quality.Packages[i].Quality.SecurityPaths = nil
	}
	if err := validateReportEffectScopes(snapshot, r); err == nil || !strings.Contains(err.Error(), "SECURITY_PATH_PROJECTION_INVALID") {
		t.Fatalf("consistent deletion across scopes was accepted: %v", err)
	}
}
