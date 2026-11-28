package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func wrapperProseFixture(t *testing.T) (Snapshot, BusinessCheck) {
	t.Helper()
	root := os.Getenv("AUDIT_NESTED_CONTEXT_ROOT")
	if root == "" {
		t.Skip("sealed source required")
	}
	s, err := SnapshotDir(filepath.Join(root, "sources/97b5feb63512"))
	if err != nil {
		t.Fatal(err)
	}
	checks := checkReplayRequirements(s)
	for _, c := range checks {
		if c.Delegation != nil && c.ToolVersion == nestedReplayVersion {
			return s, c
		}
	}
	t.Fatal("nested proof missing")
	return s, BusinessCheck{}
}

func TestNestedWrapperProseControls(t *testing.T) {
	if reviewRepairChecks[nestedWrapperArityCode] == "" || reviewRepairChecks[nestedAmbiguousRolesCode] == "" {
		t.Fatal("candidate correction route missing")
	}
	s, c := wrapperProseFixture(t)
	wrappers := boundProseWrappers(s, c.Delegation)
	if len(wrappers) < 4 {
		t.Fatal("wrapper declarations missing", len(wrappers))
	}
	for _, tc := range []struct {
		name, text string
		want       int
	}{
		{"wrong wrapper", "先 lookup(\"consumed\",receipt) 读取标记。", 1},
		{"correct wrapper", "先 lookup(receipt) 读取标记。", 0},
		{"SDK signature", "sdk.Instance.GetState(\"consumed\",receipt)", 0},
		{"correct helper order", "return writeBridge(\"consumed\",\"used\",receipt)", 0},
		{"too few helper args", "return writeBridge(\"consumed\",receipt)", 1},
		{"nested call comma", "lookup(strings.Trim(receipt,\"x,y\"))", 0},
		{"comma string", "lookup(\"x,y\")", 0},
		{"parenthesis string", "lookup(\"x)y\")", 0},
		{"identifier boundary", "otherlookup(\"consumed\",receipt)", 0},
		{"other receiver", "obj.lookup(\"consumed\",receipt)", 0},
		{"pseudocode labelled", "伪代码：lookup(\"consumed\",receipt)", 0},
		{"new clause after pseudocode", "伪代码：lookup(a,b)；实际 lookup(a,b)。", 1},
		{"denied assertion", "不应声称 lookup(\"consumed\",receipt)。", 0},
		{"later asserted error", "不应声称 lookup(a,b)。实际 lookup(a,b)。", 1},
		{"unknown function", "unknown(a,b,c)", 0},
		{"incomplete syntax", "lookup(\"consumed\",", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := len(wrapperArityMismatches(tc.text, wrappers)); got != tc.want {
				t.Fatalf("got %d want %d", got, tc.want)
			}
		})
	}
	marker := c.Delegation.Operations[2]
	for _, tc := range []struct {
		name, text string
		want       int
	}{
		{"ambiguous swapped", "保留状态键/值（consumed/used/receipt）", 1},
		{"ambiguous ordered", "保留键/值（consumed/receipt/used）", 1},
		{"fully labelled", "命名空间/键/值（consumed/receipt/used）", 0},
		{"fully labelled spaces", "命名空间 / 键 / 值（consumed/receipt/used）", 0},
		{"normal key value", "键/值（receipt/used）", 0},
		{"unrelated tuple", "键/值（other/item/data）", 0},
		{"helper expression", "writeBridge(\"consumed\",\"used\",receipt)", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := len(ambiguousSDKRoleSpans(tc.text, c.Delegation, marker)); got != tc.want {
				t.Fatalf("got %d want %d", got, tc.want)
			}
		})
	}
	copyProof := *c.Delegation
	copyProof.Operations = append([]NestedSDKOperation(nil), c.Delegation.Operations...)
	for i := range copyProof.Operations {
		copyProof.Operations[i].Evidence = []Evidence{{File: "missing.go", Quote: "func fake(a string){}"}}
	}
	if len(boundProseWrappers(s, &copyProof)) != 0 {
		t.Fatal("unbound declarations accepted")
	}
}

func TestNestedWrapperProseSealedReports(t *testing.T) {
	tapes, sources := os.Getenv("AUDIT_DISCOVERY_LIVE_TAPES"), os.Getenv("AUDIT_NESTED_CONTEXT_ROOT")
	if tapes == "" || sources == "" {
		t.Skip("sealed reports required")
	}
	for _, block := range []int{2, 3} {
		raw, err := os.ReadFile(filepath.Join(tapes, fmt.Sprintf("block-%02d/checkpoint/attempt/results.json", block)))
		var record struct {
			Tasks []struct {
				ID     string `json:"case_id"`
				Report Report `json:"report"`
			} `json:"tasks"`
		}
		if err != nil || json.Unmarshal(raw, &record) != nil {
			t.Fatal(err)
		}
		for _, row := range record.Tasks {
			if row.ID != "97b5feb63512" {
				continue
			}
			for _, fixed := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d-%v", block, fixed), func(t *testing.T) {
					replies := append([]QualityCall(nil), row.Report.Quality.Calls[:2]...)
					if fixed {
						for i := range replies {
							if block == 2 {
								replies[i].RawOutput = strings.ReplaceAll(replies[i].RawOutput, "状态键/值（consumed/used/receipt）", "命名空间/键/值（consumed/receipt/used）")
							}
							if block == 3 {
								replies[i].RawOutput = strings.ReplaceAll(replies[i].RawOutput, `lookup(\"consumed\",receipt)`, `lookup(receipt)`)
							}
						}
					}
					arm := runDiscoveryEvidenceReplay(t, filepath.Join(sources, "sources", row.ID), replies, true)
					check := arm.Report.Quality.BusinessChecks[0]
					code := nestedWrapperArityCode
					field := "basis"
					if block == 2 {
						code = nestedAmbiguousRolesCode
						field = "suggestion"
					}
					found := false
					for _, w := range check.QualityClaims227 {
						if w.Code == code {
							found = true
							text, _ := businessFieldText229(*check.Proposal, field)
							if w.Field != field || w.TextDigest != Hash([]byte(text)) || w.SourceDigest != arm.Report.SourceDigest || len(w.Evidence) == 0 || !strings.Contains(text, w.Quote) {
								t.Fatal("unbound prose witness")
							}
						}
					}
					if found == fixed {
						t.Fatal("wrong source prose outcome", found, fixed, check.Checks)
					}
					if !fixed && check.Status != "UNRESOLVED" {
						t.Fatal("invalid prose accepted")
					}
					if fixed && check.Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" {
						t.Fatal("compatible correction refused", check.Checks)
					}
					if block == 2 {
						candidate := arm.Report.Quality.Candidates[0]
						has := false
						for _, v := range candidate.Checks {
							has = has || strings.Contains(v, code)
						}
						if has == fixed {
							t.Fatal("candidate advice gate mismatch", candidate.Checks)
						}
					}
					t.Logf("wrapper_prose_replay block=%d corrected=%v status=%s", block, fixed, check.Status)
				})
			}
		}
	}
}
