package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Diagnostics on preserved outputs never replace their original scores. There
// is no provider, executed uploaded code, compiled advice or new accuracy label.
func TestV191All32Frozen190ReportsDiagnoseScopeCoverageAndResponseIdentity(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	folder := filepath.Join(root, "outputs", "quality-v1.9.0-returns")
	raw, err := os.ReadFile(filepath.Join(folder, "schedule.json"))
	if os.IsNotExist(err) {
		t.Skip("optional frozen190 reports not distributed with core")
	}
	if err != nil {
		t.Fatal(err)
	}
	var schedule []struct {
		Arm   string `json:"arm"`
		Items []struct {
			ID   string `json:"case_id"`
			Path string `json:"path"`
		} `json:"items"`
	}
	if err = json.Unmarshal(raw, &schedule); err != nil {
		t.Fatal(err)
	}
	count, scopeFixed, identityCaught := 0, 0, 0
	for i, b := range schedule {
		raw, err = os.ReadFile(filepath.Join(folder, "block-"+twoDigits188(i), "checkpoint", "attempt", "results.json"))
		if err != nil {
			t.Fatal(err)
		}
		var result struct {
			Tasks []struct {
				ID     string `json:"case_id"`
				Report Report `json:"report"`
			} `json:"tasks"`
		}
		if err = json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		paths := map[string]string{}
		for _, x := range b.Items {
			paths[x.ID] = x.Path
		}
		for _, row := range result.Tasks {
			s, e := SnapshotDir(filepath.Join(root, filepath.FromSlash(paths[row.ID])))
			if e != nil || s.Digest != row.Report.SourceDigest {
				t.Fatal(row.ID, e)
			}
			q := row.Report.Quality
			if q == nil {
				t.Fatal("missing quality report")
			}
			changes := map[string]interface{}{"arm": b.Arm, "case_id": row.ID}
			for _, topic := range q.SourceReturns {
				if topic.Proposal == nil {
					continue
				}
				d := *topic.Proposal
				if row.ID == "9cde460ecb44" && b.Arm == "baseline" {
					flows := SourceResponsePayloadFlows(s)
					if len(flows) != 1 || len(helperSuccessExampleFailures191(s, flows[0], d.Suggestion)) != 0 {
						t.Fatal("actual explicit caller example still rejected", d)
					}
					w := responseEditScopeBindings191(s, flows[0], d.Suggestion)
					if len(w) != 1 || !w[0].Bound || w[0].Kind != "EXPLICIT_CALLER_PARAMETER_OR_LOCAL" {
						t.Fatal("missing actual caller provenance", w)
					}
					scopeFixed++
					changes["caller_scope_bound"] = w
				}
			}
			decisions := []SourceReturnDecision{}
			for _, topic := range q.SourceReturns {
				if topic.Proposal != nil {
					decisions = append(decisions, *topic.Proposal)
				}
			}
			validated := validatedReturnTopics191(s, decisions)
			for _, c := range q.Candidates {
				if c.Proposal == nil {
					continue
				}
				f := patchFinding(c.Draft, c.Proposal.Patch)
				failures := sourceReturnFieldFailures(s, f, c.Proposal.Basis)
				if row.ID == "7953f657eaf2" && b.Arm == "candidate" {
					if !hasExplanationCheck189(failures, "SOURCE_LITERAL_RESPONSE_NOT_CURRENT_INPUT") {
						t.Fatal("actual bad withdrawal basis escaped", c.Proposal)
					}
					identityCaught++
					changes["new_identity_failures"] = failures
				}
				_, bindings := composeResponseCoverage191(s, c.ID, f, c.Checks, validated)
				if row.ID == "5e5c85832dce" && b.Arm == "candidate" && len(bindings) == 0 {
					t.Fatal("actual complementary helper-parameter advice did not cover main omission", c.Checks)
				}
				if len(bindings) > 0 {
					changes["finite_coverage_only"] = bindings
				}
			}
			t.Log(string(JSON(changes)))
			count++
		}
	}
	if count != 32 || scopeFixed != 1 || identityCaught != 1 {
		t.Fatal(count, scopeFixed, identityCaught)
	}
}

func TestV191PromptBytesComparedUnderPrivate190Control(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, responseHelper185, nil)
	prior := s
	prior.legacyResponseComposition191 = true
	old := sourceReturnReviewPrompt(prior, sourceFocusedReviewPrompt(prior, nil, "base"))
	next := sourceReturnReviewPrompt(s, sourceFocusedReviewPrompt(s, nil, "base"))
	if len(next) >= len(old) {
		t.Fatal("total owned prompt decorations did not shrink", len(old), len(next))
	}
	t.Log(string(JSON(map[string]interface{}{"baseline190_bytes": len(old), "candidate191_bytes": len(next), "bytes_removed": len(old) - len(next), "scope": "Owned guide paths only, including new191 obligations; bytes are not model tokens, online latency or whole request size. Full source/data/schema are unchanged by deduplication."})))
}
