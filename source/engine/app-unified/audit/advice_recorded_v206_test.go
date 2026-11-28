package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestV206ActualRecordedAdviceAndEffectFields(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("recorded project fixture required")
	}
	cohort := filepath.Join(root, "outputs/quality-v2.0.5-pair")
	var manifest []struct {
		ID    string            `json:"case_id"`
		Path  string            `json:"path"`
		Files map[string]string `json:"files"`
	}
	raw, err := os.ReadFile(filepath.Join(cohort, "public-manifest.json"))
	if err != nil || json.Unmarshal(raw, &manifest) != nil {
		t.Fatal("recorded manifest", err)
	}
	var path string
	for _, item := range manifest {
		if item.ID == "fac5cb3e00d3" {
			path = filepath.Join(root, filepath.FromSlash(item.Path))
			for n, h := range item.Files {
				data, e := os.ReadFile(filepath.Join(path, n))
				if e != nil || Hash(data) != h {
					t.Fatal("source pin", n, e)
				}
			}
		}
	}
	if path == "" {
		t.Fatal("recorded source not found")
	}
	for block := 0; block < 4; block++ {
		t.Run(fmt.Sprint(block), func(t *testing.T) {
			var original struct {
				Tasks []struct {
					ID     string `json:"case_id"`
					Report Report `json:"report"`
				} `json:"tasks"`
			}
			raw, e := os.ReadFile(filepath.Join(cohort, fmt.Sprintf("block-%02d/checkpoint/attempt/results.json", block)))
			if e != nil || json.Unmarshal(raw, &original) != nil {
				t.Fatal(e)
			}
			var report *Report
			for i := range original.Tasks {
				if original.Tasks[i].ID == "fac5cb3e00d3" {
					report = &original.Tasks[i].Report
				}
			}
			if report == nil || report.Quality.Execution != "COMPLETE" || len(report.Findings) != 1 {
				t.Fatal("original fixture not complete")
			}
			session := &unifiedSession{q: Request{Path: path}, r: Report{Quality: &QualityReport{}}}
			if err := snapshotStage(context.Background(), session); err != nil {
				t.Fatal(err)
			}
			s := session.source
			if s.Digest != report.SourceDigest {
				t.Fatal("source changed")
			}
			f := report.Findings[0]
			codes := candidateChecks(s, f, sdkReference(s))
			wanted := []string{"NUMERIC_SDK_EFFECT_SUCCESS_PRECONDITION_UNSPECIFIED", "NUMERIC_ADVICE_REJECT_PREDICATE_COUNTEREXAMPLE", "NUMERIC_SDK_EFFECT_SUCCESS_PRECONDITION_DENIED", ""}[block]
			if wanted != "" && !hasAdviceCheck206(codes, wanted) {
				t.Fatal("actual bad field passed", block, codes)
			}
			if wanted == "" {
				for _, code := range codes {
					if len(code) >= 8 && code[:8] == "NUMERIC_" {
						t.Fatal("actual supported field rejected", codes)
					}
				}
			}
			// Repairs of the two independent conditions are evaluated independently.
			f.Preconditions = "ParseInt解析成功且writeValue的PutState成功。"
			f.Suggestion = `先判断 parsed<1||parsed>90，越界立即返回 sdk.Error("range")；保留解析和写入错误处理。`
			for _, failure := range adviceToolFieldFailures206(s, f, "") {
				t.Fatal("corrected actual fields rejected", failure)
			}
		})
	}
}

func TestV206OtherFileCannotShadowTheBoundIntegerType(t *testing.T) {
	s, f := adviceFixture206(t)
	raw := []byte("package p\nfunc int8(v int64)int64{return v}\n")
	s.Manifest.Files = append(s.Manifest.Files, File{Path: "shadow.go", Size: len(raw), SHA256: Hash(raw), Data: raw})
	s.rangeTools206 = nil
	f.Suggestion = `先判断 parsed<1||parsed>90，越界即返回 sdk.Error("range")。`
	witnesses := rangeAdviceWitnesses206(s, f, "")
	if len(witnesses) != 1 || witnesses[0].Error != "SOURCE_PACKAGE_INTEGER_TYPE_SHADOWED" {
		t.Fatal(witnesses)
	}
}
