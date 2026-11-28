package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV222RecordedMarkerAdviceInputDomain(t *testing.T) {
	raw, e := os.ReadFile(filepath.Join("testdata", "v222", "marker_advice.json"))
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct {
		ID     string `json:"case_id"`
		Arm    string `json:"arm"`
		Digest string `json:"source_digest"`
		Files  map[string]struct {
			SHA   string `json:"sha256"`
			Bytes []byte `json:"bytes"`
		} `json:"source_files"`
		Check    BusinessCheck    `json:"business_check"`
		Proposal BusinessDecision `json:"proposal"`
		Blocked  bool             `json:"expect_blocked"`
	}
	if json.Unmarshal(raw, &cases) != nil || len(cases) != 4 {
		t.Fatal("fixture coverage")
	}
	for _, tc := range cases {
		t.Run(tc.ID+"/"+tc.Arm, func(t *testing.T) {
			dir := t.TempDir()
			for n, f := range tc.Files {
				if Hash(f.Bytes) != f.SHA {
					t.Fatal("source pin", n)
				}
				if e := AtomicWrite(filepath.Join(dir, n), f.Bytes); e != nil {
					t.Fatal(e)
				}
			}
			session := &unifiedSession{q: Request{Path: dir}, r: Report{Quality: &QualityReport{}}}
			if e := snapshotStage(context.Background(), session); e != nil {
				t.Fatal(e)
			}
			s := session.source
			if s.Digest != tc.Digest || len(session.r.Quality.BusinessChecks) != 1 {
				t.Fatal("source binding")
			}
			c := session.r.Quality.BusinessChecks[0]
			if c.ID != tc.Check.ID {
				t.Fatal("original check identity changed")
			}
			out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{tc.Proposal}, sdkReference(s))
			if len(out) != 1 {
				t.Fatal(out, e)
			}
			if (e != nil) != tc.Blocked || (out[0].Status == "UNRESOLVED") != tc.Blocked {
				t.Fatalf("blocked=%t want%t status=%s checks=%v e=%v", e != nil, tc.Blocked, out[0].Status, out[0].Checks, e)
			}
			if tc.Blocked && !strings.Contains(string(JSON(out)), "marker_advice") {
				t.Fatal("source-bound counterexample provenance missing")
			}
		})
	}
}

func markerAdviceFixture222(t *testing.T, guard bool) (Snapshot, BusinessCheck, BusinessDecision) {
	t.Helper()
	prefix := ""
	if guard {
		prefix = `if receiptID==""{return sdk.Error("empty")};`
	}
	_, old := businessFixture(t, prefix+businessRead+strings.Replace(businessMark, `"1"`, `""`, 1)+businessWrite)
	s := currentSnapshot207(t, old)
	records := checkReplayRequirements(s)
	if len(records) != 1 || records[0].SourceStatus != "DECLARED_GUARD_MISSING" {
		t.Fatal("source not supported", records)
	}
	c := records[0]
	d := BusinessDecision{ID: c.ID, Disposition: "candidate_violation", Basis: "源码写入空标记，used非空的判重无法成立。", Preconditions: "SDK读写成功且第一次标记为空。", EvidenceIDs: []string{c.ID}}
	for _, cause := range c.Causes {
		d.CauseIDs = append(d.CauseIDs, cause.ID)
		d.RepairActions = append(d.RepairActions, cause.Repair)
	}
	return s, c, d
}
func TestV222MarkerExpressionsAndSourceDomains(t *testing.T) {
	for _, tc := range []struct {
		name, expr     string
		guard, blocked bool
	}{
		{"literal", "\"1\"", false, false},
		{"identifier_empty_allowed", "receiptID", false, true},
		{"identifier_guarded", "receiptID", true, false},
		{"empty_literal", "\"\"", false, true},
		{"empty_literal_guarded", "\"\"", true, true},
		{"prefix_literal", "\"tag|\"+receiptID", false, false},
		{"suffix_literal", "receiptID+\"|\"", false, false},
		{"empty_suffix", "receiptID+\"\"", false, true},
		{"two_empty_parameters", "receiptID+value", false, true},
		{"guarded_concatenation", "receiptID+value", true, false},
		{"unsupported_expression", "strings.TrimSpace(receiptID)", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c, d := markerAdviceFixture222(t, tc.guard)
			d.Suggestion = `将标记写为非空值 PutState("used",receiptID,` + tc.expr + `)，保留全部错误检查与失败拒绝。`
			out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
			if (e != nil) != tc.blocked || len(out) != 1 {
				t.Fatalf("blocked=%t want%t e=%v out=%s", e != nil, tc.blocked, e, JSON(out))
			}
		})
	}
}

func TestV222MarkerTargetAndProhibitionControls(t *testing.T) {
	for _, tc := range []struct {
		name, suggestion string
		blocked          bool
	}{
		{"wrong_namespace", `将标记写为非空值 PutState("other",receiptID,"1")，保留错误处理。`, true},
		{"wrong_sdk_alias", `将标记写为非空值 other.Instance.PutState("used",receiptID,"1")，保留错误处理。`, true},
		{"prose_bad_identifier", `标记写入非空值（如"1"或receiptID本身），保留错误处理。`, true},
		{"prose_candidate_identifier", `标记写入非空值（例如写入receiptID或固定非空值），保留错误处理。`, true},
		{"warning", `主修复使用非空常量"1"，保留错误处理；不要用PutState("used",receiptID,receiptID)。`, false},
		{"denied_warning", `保留错误处理并写入非空标记；不是不要用PutState("used",receiptID,receiptID)。`, true},
		{"quoted_criticism", `主修复写入非空常量"1"，保留错误处理；原建议中“PutState("used",receiptID,receiptID)”表述不准确。`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c, d := markerAdviceFixture222(t, false)
			d.Suggestion = tc.suggestion
			out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
			if (e != nil) != tc.blocked {
				t.Fatalf("blocked=%t want%t e=%v out=%s", e != nil, tc.blocked, e, JSON(out))
			}
		})
	}
}
