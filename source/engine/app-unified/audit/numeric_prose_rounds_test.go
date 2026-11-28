package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNumericProseGateHistoricalUnsignedHelper(t *testing.T) {
	root := os.Getenv("AUDIT_ARCHIVED_NUMERIC_STUDY")
	if root == "" {
		t.Skip("requires the frozen local reports")
	}
	s, err := SnapshotDir(filepath.Join(root, "sources", "25948f36de78"))
	if err != nil || s.Digest != "687b558d054cede5fed6b16ba7272b15dcac73c66031a349eaf170e9275fd91b" {
		t.Fatal("archived source does not match", err, s.Digest)
	}
	s.claimScope220, s.semanticGuards218 = true, true
	for _, entry := range []struct{ block, report, sha string }{
		{"block-01", "cf3fec3d01806f47dd3817cc505476f7", "6b67cc4f0f217bb33918395e9490ef8acf115f1843540b181a97ec7cdd9218ba"},
		{"block-12", "c5c5d723ae18946573cfe098c7a14d2a", "199caff221a7d3703b0f67ca23a83d6aa32f8db4231183fa03fbdc6a90199763"},
	} {
		t.Run(entry.block, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(root, entry.block, "checkpoint/attempt/store/25948f36de78", entry.report, "report.json"))
			if err != nil || Hash(raw) != entry.sha {
				t.Fatal("archived report does not match", err)
			}
			var report Report
			if err := json.Unmarshal(raw, &report); err != nil {
				t.Fatal(err)
			}
			f := report.Findings[0]
			basis := report.Quality.Candidates[0].Basis
			failed := map[string]bool{}
			for _, w := range semanticGuardWitnesses218(s, f, basis) {
				if w.Check == numericConversionExampleCheck {
					failed[w.Field] = true
				}
			}
			if !failed["reason"] || !failed["basis"] {
				t.Fatal("historical incorrect conversion passed in an original field", failed)
			}
			if entry.block == "block-12" &&
				!hasGuard218(semanticGuardWitnesses218(s, f, basis), numericGuardExampleCheck) {
				t.Fatal("historical rejected conversion was accepted as a passing example")
			}
			plan := buildRepairFieldPlan(s, CandidateRecord{ID: "numeric-check", Draft: f, Basis: basis})
			if !strings.Contains(strings.Join(plan.RequiredPatchFields, ","), "reason") {
				t.Fatal("repair did not require changing the erroneous reason")
			}
		})
	}
}

func TestNumericProseGateRejectsIncorrectUnsignedMapping(t *testing.T) {
	s, f := numericScopeFixture220(t, numericSource218)
	f.Evidence = flowFinding211(t, s, "main.go", "q:=uint8(n);if q<9", "CM-G05").Evidence
	if modularScopeProof220(s, f) == nil {
		t.Fatal("missing source-bound parser and conversion")
	}
	f.Reason = "解析后收窄，例如 uint8(14) 转换为 15。"
	f.Preconditions = "十进制解析必须成功。"
	f.Suggestion = "解析并检查原始输入范围后再转换。"
	d := ReviewDecision{ID: "one", Disposition: "accept", Basis: "源代码先解析后转换。"}
	got, err := applyReview(s, []CandidateRecord{{ID: "one", Original: f, Draft: f}}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if err != nil || len(got) != 1 {
		t.Fatal(got, err)
	}
	if got[0].Disposition != "unresolved" || !strings.Contains(strings.Join(got[0].Checks, " "), "SOURCE_NUMERIC_EXAMPLE_CONTRADICTS_CONVERSION") {
		t.Fatalf("source-bound arithmetic defect not rejected: disposition=%q checks=%v", got[0].Disposition, got[0].Checks)
	}
}

func TestNumericProseGatePreservesCorrectAndUnrelatedStatements(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		rejected   bool
	}{
		{"correct explicit conversion", "uint8(14) 转换为 14。", false},
		{"wrong untyped conversion with bound context", "窄化为 uint8，例如14→15。", true},
		{"cache counts are not conversion evidence", "14→15 条缓存记录。", false},
		{"different integer conversion", "uint16(14) 转换为 15。", false},
		{"corrective quotation", "原说法“uint8(14) 转换为 15”是错误的。", false},
		{"independent narrowing after corrective quotation", "原说法“uint8(14) 转换为 15”是错误的。uint8(16) 转换为 17。", true},
		{"negative unsigned parse", "uint8(-1) 转换为 255。", true},
		{"overflowing decimal parse", "uint8(18446744073709551616) 转换为 0。", true},
		{"decimal number outside integer claim", "uint8 转换误差为 1.14→15.2。", false},
		{"bare equality outside conversion claim", "设重试次数=2，日志显示 2=3。", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := numericScopeFixture220(t, numericSource218)
			f.Preconditions = tc.text
			for _, field := range []string{"reason", "preconditions", "basis"} {
				basis := ""
				f.Reason, f.Preconditions = "", ""
				switch field {
				case "reason":
					f.Reason = tc.text
				case "preconditions":
					f.Preconditions = tc.text
				case "basis":
					basis = tc.text
				}
				checked := semanticGuardWitnesses218(s, f, basis)
				if hasGuard218(checked, numericConversionExampleCheck) != tc.rejected {
					t.Fatalf("field %s wanted rejection %v, got %+v", field, tc.rejected, checked)
				}
				for _, witness := range checked {
					if witness.Check == numericConversionExampleCheck &&
						(witness.Field != field || witness.Quote != tc.text[witness.Start:witness.End] ||
							len(witness.References) == 0 || witness.SourceDigest != s.Digest) {
						t.Fatal("unbound failure", witness)
					}
				}
			}
		})
	}
}

func TestNumericProseGateChecksAssertedRangeOutcome(t *testing.T) {
	for _, tc := range []struct {
		text   string
		reject bool
	}{
		{"uint8(0) 转换为 0，仍可通过范围检查。", true},
		{"窄化为 uint8，例如0→0、14→14，均落在 [9,180] 内。", true},
		{"uint8(0) 转换为 0，未通过范围检查。", false},
		{"uint8(14) 转换为 14，通过范围检查。", false},
		{"窄化为 uint8，0→0、14→14，后者通过范围检查。", false},
		{"窄化为 uint8，0→0，位于 [9,180] 之外。", false},
		{"窄化为 uint8，0→0，位于 [0,255] 内。", false},
		{"原说法“uint8(0) 转换为 0，并通过范围检查”是错误的。", false},
	} {
		s, f := numericScopeFixture220(t, numericSource218)
		f.Reason = tc.text
		if hasGuard218(semanticGuardWitnesses218(s, f, ""), numericGuardExampleCheck) != tc.reject {
			t.Fatalf("wanted reject %v for %q", tc.reject, tc.text)
		}
	}
}
