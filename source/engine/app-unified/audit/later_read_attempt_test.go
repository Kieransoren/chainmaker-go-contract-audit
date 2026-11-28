package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLaterReadAttemptControls(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		missing    bool
	}{
		{"intervening stored marker", "后续同 receipt 调用时 GetState 能读到先前写入的空标记值。", true},
		{"lookup result", "后续同 receipt 调用 lookup 仍得空串。", true},
		{"first success insufficient", "首次 GetState 返回 nil 错误；后续 lookup 仍得空串。", true},
		{"lookup explicit nil", "后续 lookup 返回 nil 错误且返回空串。", false},
		{"lookup explicitly successful", "后续 lookup 成功返回空串。", false},
		{"getstate explicitly successful", "再次 GetState 成功返回空字符串。", false},
		{"nil after result", "后续 lookup 仍得空串且错误为 nil。", false},
		{"nil before result", "后一次 GetState 返回 nil 错误且返回值为空串。", false},
		{"write error not read error", "后续 lookup 仍得空串，PutState 返回 nil 错误。", true},
		{"write conjunction not read error", "后续 lookup 仍得空串，stamp 写入且无错误。", true},
		{"read proof before write", "后续 lookup 仍得空串且无错误，stamp 返回 nil。", false},
		{"both reads explicit", "两次 GetState 均返回 nil 错误；后续 lookup 仍得空串。", false},
		{"write only global", "两次 PutState 均返回 nil 错误；后续 lookup 仍得空串。", true},
		{"unconfirmed", "后续是否 GetState 能读到先前写入的空标记值尚未确认。", false},
		{"uncertain", "后续 GetState 可能返回空串。", false},
		{"first only", "首次 lookup 成功返回空串。", false},
		{"nonempty", "后续 lookup 返回非空值且错误为 nil，拒绝重复。", false},
		{"nonempty no error claim", "后续 lookup 返回非空值，拒绝重复。", false},
		{"not empty", "后续 GetState 返回值不为空串。", false},
		{"not confirmed nil", "后续 lookup 仍得空串，GetState 未确认返回 nil 错误。", true},
		{"nil not guaranteed", "后续 lookup 仍得空串，GetState 不保证返回 nil 错误。", true},
		{"negative nil assertion", "后续 lookup 仍得空串，GetState 并非返回 nil 错误。", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := len(laterMarkerReadErrorsUnspecified(tc.text)) > 0; got != tc.missing {
				t.Fatalf("missing=%v want=%v text=%s", got, tc.missing, tc.text)
			}
		})
	}
}

func TestLaterReadAttemptSealedWorkflow(t *testing.T) {
	tapes, sources := os.Getenv("AUDIT_DISCOVERY_LIVE_TAPES"), os.Getenv("AUDIT_NESTED_CONTEXT_ROOT")
	if tapes == "" || sources == "" {
		t.Skip("requires sealed live responses and sources")
	}
	for block := 0; block < 4; block++ {
		data, err := os.ReadFile(filepath.Join(tapes, fmt.Sprintf("block-%02d", block), "checkpoint/attempt/results.json"))
		var recorded struct {
			Tasks []struct {
				ID     string `json:"case_id"`
				Report Report `json:"report"`
			} `json:"tasks"`
		}
		if err != nil || json.Unmarshal(data, &recorded) != nil || len(recorded.Tasks) != 4 {
			t.Fatal("sealed cohort incomplete", err)
		}
		for _, row := range recorded.Tasks {
			t.Run(fmt.Sprintf("%d-%s", block, row.ID), func(t *testing.T) {
				for _, final := range []bool{false, true} {
					t.Run(fmt.Sprint(final), func(t *testing.T) {
						replies := append([]QualityCall(nil), row.Report.Quality.Calls[:2]...)
						if final {
							var body map[string]interface{}
							if json.Unmarshal([]byte(replies[1].RawOutput), &body) != nil {
								t.Fatal("raw review missing")
							}
							decisions := body["business_decisions"].([]interface{})
							if len(decisions) != 1 {
								t.Fatal("unexpected decisions")
							}
							// Replay the actually retained field, including any exact correction.
							decisions[0].(map[string]interface{})["preconditions"] = row.Report.Quality.BusinessChecks[0].Proposal.Preconditions
							replies[1].RawOutput = string(JSON(body))
						}
						arm := runDiscoveryEvidenceReplay(t, filepath.Join(sources, "sources", row.ID), replies, true)
						check := arm.Report.Quality.BusinessChecks[0]
						want := row.ID == "eba843d677be" && (!final || block == 1 || block == 3)
						got := false
						for _, witness := range check.QualityClaims227 {
							if witness.Code != nestedLaterReadErrorCode {
								continue
							}
							got = true
							if witness.Field != "preconditions" || witness.SourceDigest != arm.Report.SourceDigest ||
								witness.TextDigest != Hash([]byte(check.Proposal.Preconditions)) || len(witness.Evidence) == 0 ||
								!strings.Contains(check.Proposal.Preconditions, witness.Quote) {
								t.Fatal("unbound witness")
							}
						}
						if got != want {
							t.Fatalf("later-read witness=%v want=%v checks=%v", got, want, check.Checks)
						}
						if want && check.Status != "UNRESOLVED" {
							t.Fatal("missing premise accepted", check.Status)
						}
						if row.ID == "2d2e885b4c81" && check.Status != "SOURCE_CONSISTENT_REVIEW_REQUIRED" {
							t.Fatal("safe control rejected", check.Status)
						}
						t.Logf("later_read_replay block=%d case=%s final=%v missing=%v status=%s", block, row.ID, final, got, check.Status)
					})
				}
			})
		}
	}
}
