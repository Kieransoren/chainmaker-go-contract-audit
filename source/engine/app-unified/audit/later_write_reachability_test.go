package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func laterWriteFixture(t *testing.T, renamed bool) (Snapshot, BusinessCheck) {
	t.Helper()
	base := os.Getenv("AUDIT_NESTED_CONTEXT_ROOT")
	if base == "" {
		t.Skip("sealed sources required")
	}
	root := filepath.Join(base, "sources", "eba843d677be")
	if renamed {
		clone := t.TempDir()
		entries, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(root, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			text := strings.NewReplacer("persist", "saveBusiness", "stamp", "writeMarker").Replace(string(raw))
			if err = os.WriteFile(filepath.Join(clone, e.Name()), []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
		}
		root = clone
	}
	s, err := SnapshotDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range checkReplayRequirements(s) {
		if c.ToolVersion == nestedReplayVersion && c.Delegation != nil {
			return s, c
		}
	}
	t.Fatal("nested source proof missing")
	return s, BusinessCheck{}
}

func TestLaterWriteReachabilityControls(t *testing.T) {
	s, c := laterWriteFixture(t, false)
	for _, tc := range []struct {
		name, text string
		want       bool
	}{
		{"unqualified both writes", "后续 lookup 返回空值且错误为 nil，并继续执行 persist 与 stamp。", true},
		{"first write not later", "首次 persist 与 stamp 的 PutState 均返回 nil 错误；后续 lookup 返回空且错误为 nil，并继续执行 persist 与 stamp。", true},
		{"read not write", "后续 GetState 返回 nil 错误，继续执行 stamp。", true},
		{"later checked write", "后续 persist 返回 nil 错误，才执行 stamp。", false},
		{"later joint writes", "后续 persist 与 stamp 的 PutState 均返回 nil 错误，继续执行 stamp。", false},
		{"all attempts success", "两次 SDK 调用均返回 nil 错误；后续继续执行 persist 与 stamp。", false},
		{"all reads not writes", "两次 GetState 均返回 nil 错误；后续继续执行 persist 与 stamp。", true},
		{"reaches only business write", "后续 lookup 返回空且错误为 nil，只执行 persist。", false},
		{"later failure denial", "后续 persist 返回非 nil 错误，不能执行 stamp。", false},
		{"uncertain reachability", "后续是否执行 stamp 尚未确认。", false},
		{"possible reachability", "后续可能执行 stamp。", false},
		{"first only", "首次继续执行 persist 与 stamp。", false},
		{"unknown operation", "后续执行 writeUnbound。", false},
		{"identifier prefix", "后续执行 stampOther。", false},
		{"unconfirmed write", "后续未确认 persist 返回 nil 错误，继续执行 stamp。", true},
		{"successful other operation", "后续 stamp 返回 nil 错误，继续执行 persist 与 stamp。", true},
		{"first in later segment", "后续读取为空，首次 persist 返回 nil 错误，继续执行 stamp。", true},
		{"same attempt call syntax", "第二次 persist(payload,stateID) 返回 nil 错误，随后执行 stamp。", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := len(laterWriteReachabilityFailures(s, c.Delegation, tc.text)) > 0
			if got != tc.want {
				t.Fatalf("got=%v want=%v text=%s", got, tc.want, tc.text)
			}
		})
	}
	forged := *c.Delegation
	forged.Operations = append([]NestedSDKOperation(nil), c.Delegation.Operations...)
	forged.Operations[1].Evidence = nil
	if len(laterWriteReachabilityFailures(s, &forged, "后续执行 stamp。")) != 0 {
		t.Fatal("unbound error guard used")
	}
	rs, rc := laterWriteFixture(t, true)
	if len(laterWriteReachabilityFailures(rs, rc.Delegation, "后续读取返回 nil 错误，继续执行 saveBusiness 与 writeMarker。")) == 0 {
		t.Fatal("renamed source lost gate")
	}
	if len(laterWriteReachabilityFailures(rs, rc.Delegation, "后续 saveBusiness 返回 nil 错误，继续执行 writeMarker。")) != 0 {
		t.Fatal("renamed valid condition rejected")
	}
}

func TestLaterWriteKeyInferenceControls(t *testing.T) {
	p := &ReplayDelegationProof{Inputs: map[string]string{"content": "payload-key"}}
	pattern := laterReadClaim(p, &ReplayAttemptConditions{PayloadKey: "payload-key"})
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"不同 content 时，读取的是另一个键（content），其值为空。", true},
		{"不同 content 时，若读取的是另一个键且其值为空，才考虑路径。", false},
		{"不同 content 时，读取的是另一个键，其值是否为空未知。", false},
		{"不同 content 时，读取的是另一个键，其值可能为空。", false},
		{"不能声称不同 content 时，读取的是另一个键，其值为空。", false},
		{"不同 contentHash 时，读取的是另一个键，其值为空。", false},
	} {
		t.Run(tc.text, func(t *testing.T) {
			got := false
			for _, loc := range pattern.FindAllStringSubmatchIndex(tc.text, -1) {
				got = got || (!laterReadOutcomeQualified(tc.text, loc) && assertedNestedProseSpan(tc.text, loc[0], loc[1]))
			}
			if got != tc.want {
				t.Fatalf("got=%v want=%v", got, tc.want)
			}
		})
	}
}

func TestLaterWriteCombinedSealedReplay(t *testing.T) {
	tapes, sources := os.Getenv("AUDIT_COMBINED_QUALITY_TAPES"), os.Getenv("AUDIT_NESTED_CONTEXT_ROOT")
	if tapes == "" || sources == "" {
		t.Skip("sealed live records required")
	}
	// Every candidate/previous final proposal, including the safe controls.
	for _, block := range []int{1, 2, 3, 4} {
		raw, err := os.ReadFile(filepath.Join(tapes, fmt.Sprintf("block-%02d/checkpoint/attempt/results.json", block)))
		var batch struct {
			Tasks []struct {
				ID     string `json:"case_id"`
				Report Report `json:"report"`
			} `json:"tasks"`
		}
		if err != nil || json.Unmarshal(raw, &batch) != nil || len(batch.Tasks) != 4 {
			t.Fatal("sealed batch missing", err)
		}
		for _, row := range batch.Tasks {
			t.Run(fmt.Sprintf("%d-%s", block, row.ID), func(t *testing.T) {
				replies := append([]QualityCall(nil), row.Report.Quality.Calls[:2]...)
				var body map[string]interface{}
				if json.Unmarshal([]byte(replies[1].RawOutput), &body) != nil {
					t.Fatal("review missing")
				}
				// Use exactly the retained final proposal, without restarting corrections.
				body["business_decisions"] = []BusinessDecision{*row.Report.Quality.BusinessChecks[0].Proposal}
				replies[1].RawOutput = string(JSON(body))
				code, field := "", ""
				if block == 3 && row.ID == "eba843d677be" {
					code, field = nestedLaterWriteReachabilityCode, "preconditions"
				}
				if block == 3 && row.ID == "e89a92542625" {
					code, field = nestedLaterReadCode, "basis"
				}
				for _, fixed := range []bool{false, true} {
					if fixed && code == "" {
						continue
					}
					t.Run(fmt.Sprint(fixed), func(t *testing.T) {
						local := append([]QualityCall(nil), replies...)
						if fixed {
							d := *row.Report.Quality.BusinessChecks[0].Proposal
							if field == "basis" {
								d.Basis = "读取键来自 payload，标记写入键来自 receipt。两者来源不同；读取另一个键时，其值是否为空与错误是否为 nil 是独立前提，不由 payload 改变推出。"
							} else {
								d.Preconditions = "首次 payload 为空且 GetState 返回空值和 nil 错误，persist 与 stamp 均返回 nil 错误；后续同一 receipt 的 GetState 返回空值且错误为 nil，并且 persist 返回 nil 错误，才继续执行 stamp。未执行目标合约，未验证链上提交或回滚。"
							}
							body["business_decisions"] = []BusinessDecision{d}
							local[1].RawOutput = string(JSON(body))
						}
						arm := runDiscoveryEvidenceReplay(t, filepath.Join(sources, "sources", row.ID), local, true)
						check := arm.Report.Quality.BusinessChecks[0]
						found := false
						for _, w := range check.QualityClaims227 {
							if w.Code == code {
								found = true
								text, _ := businessFieldText229(*check.Proposal, field)
								if w.Field != field || w.SourceDigest != arm.Report.SourceDigest || w.TextDigest != Hash([]byte(text)) || text[w.Start:w.End] != w.Quote || len(w.Evidence) == 0 {
									t.Fatal("unbound witness")
								}
							}
						}
						if code != "" {
							if found == fixed {
								t.Fatal("gate mismatch", check.Checks)
							}
							if !fixed && check.Status != "UNRESOLVED" {
								t.Fatal("unsafe prose accepted")
							}
							if fixed && check.Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" {
								t.Fatal("corrected prose rejected", check.Checks)
							}
						}
						if row.ID == "2d2e885b4c81" && check.Status != "SOURCE_CONSISTENT_REVIEW_REQUIRED" {
							t.Fatal("safe control rejected", check.Checks)
						}
						t.Logf("combined_prose_replay block=%d case=%s corrected=%v status=%s", block, row.ID, fixed, check.Status)
					})
				}
			})
		}
	}
}
