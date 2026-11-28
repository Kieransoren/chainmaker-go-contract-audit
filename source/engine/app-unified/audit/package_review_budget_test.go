package audit

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestR06PackageReviewBudgetChecksEachPacket(t *testing.T) {
	for _, mode := range []string{"complete", "extended", "wrong packet", "unknown usage"} {
		t.Run(mode, func(t *testing.T) {
			source := "package p\n// " + strings.Repeat("a", 30000)
			limit := qualityInputByteLimit
			if mode == "extended" {
				source += strings.Repeat("b", 27000)
				limit = packageReviewByteLimit
			}
			files := []map[string]string{{"path": "main.go", "source": source}}
			candidates := make([]map[string]interface{}, 4)
			for i := range candidates {
				candidates[i] = map[string]interface{}{"candidate_id": fmt.Sprintf("candidate-%04d", i+1), "original_field": strings.Repeat("z", 8000)}
			}
			calls := 0
			s := unifiedSession{packageContext: true, store: Store{Root: t.TempDir()},
				q: Request{Model: qualityTestConfig()}, r: Report{Quality: &QualityReport{}},
				caller: func(_ context.Context, config ModelConfig, prompt string, data, out interface{}) (Usage, error) {
					calls++
					input := data.(map[string]interface{})
					if config.InputByteLimit != limit || len(JSON(data))+len(prompt) > config.InputByteLimit || input["files"].([]map[string]string)[0]["source"] != source || input["sdk_reference"] != "pinned" {
						t.Fatal("packet changed the reference or exceeded the request limit")
					}
					for _, c := range input["candidates"].([]map[string]interface{}) {
						id := c["candidate_id"].(string)
						if mode == "wrong packet" {
							id = "candidate-0004"
						}
						result := out.(*ReviewOutput)
						result.Decisions = append(result.Decisions, ReviewDecision{ID: id, Disposition: "unresolved"})
					}
					if mode == "unknown usage" {
						return Usage{Requests: 1, InputTokens: -1}, nil
					}
					return Usage{Requests: 1, InputTokens: 1, OutputTokens: 1, CostKnownUSD: true}, nil
				}}
			input := map[string]interface{}{"files": files, "candidates": candidates, "sdk_reference": "pinned"}
			var out ReviewOutput
			err := s.dispatchCandidateReview(context.Background(), "review", input, candidates, &out)
			if mode == "complete" || mode == "extended" {
				if err != nil || calls != 2 || !reviewPacketCoverage(candidates, out) || s.r.Usage.Requests != 2 {
					t.Fatalf("coverage=%v calls=%d error=%v", out.Decisions, calls, err)
				}
			} else if err == nil || calls != 1 || out.Decisions != nil {
				t.Fatalf("expected fail-closed review, calls=%d error=%v", calls, err)
			}
			if len(input["candidates"].([]map[string]interface{})) != 4 {
				t.Fatal("original candidate inventory was changed")
			}
		})
	}
}

func TestR06HistoricalSDKReferenceUsesExactVersion(t *testing.T) {
	dir, source := testDetectionSnapshot(t, strings.Replace(detectionFixture, "PLACE_GUARD", "", 1), "", "v2.3.2")
	ref := detectionSDK(sdkReference(source))
	if ref.Status != "DECLARED_VERSION_MATCH" || ref.DeclaredVersion != "v2.3.2" || ref.Methods["Sender"] == "" || ref.Methods["CallContract"] == "" || sdkPublicSymbols232["NewStoreMap"] != "function" {
		t.Fatalf("historical SDK reference was not pinned: %s %s", ref.Status, ref.InterfaceSHA)
	}
	if got := sdkReference(source); got.Status != "DECLARED_VERSION_NOT_AVAILABLE" {
		t.Fatal("legacy proof profile unexpectedly enabled")
	}
	if checks := sdkTextChecks(source, "sdk.NewStoreMap; sdk.Instance.Sender; sdk.Instance.CallContract", ref); len(checks) != 0 {
		t.Fatal(checks)
	}
	if checks := sdkTextChecks(source, "sdk.BulletproofsInstanceImpl", ref); len(checks) != 1 || !strings.Contains(checks[0], "UNKNOWN_SDK_PACKAGE_SYMBOL") {
		t.Fatalf("a newer package export was accepted: %v", checks)
	}
	r, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "historical-sdk", Mode: "audit", Model: ModelConfig{Kind: "off"}}, nil)
	if err != nil || r.Quality.SDK.InterfaceSHA != ref.InterfaceSHA || len(r.Quality.SecurityPaths) != 1 || r.Quality.SecurityPaths[0].SDKInterfaceSHA != ref.InterfaceSHA {
		t.Fatalf("formal scan did not bind the exact SDK reference: %v", err)
	}
}

func TestR06DiscoveryOmitsOnlyDerivedLargeLineIndex(t *testing.T) {
	quote := "func f(x int64) int8 { return int8(x) }"
	source := "package p\n" + strings.Repeat("// reserved comment line\n", 500) + quote + "\n"
	dir, _ := qualityFixture(t, source)
	calls := 0
	caller := func(_ context.Context, config ModelConfig, prompt string, data, out interface{}) (Usage, error) {
		calls++
		packet := data.(map[string]interface{})
		if packet["files"].([]map[string]string)[0]["source"] != source || packet["sdk_reference"] == nil || packet["source_facts"] == nil || packet["business_policy"] == nil || len(prompt)+len(JSON(packet)) > config.InputByteLimit {
			t.Fatal("oversized or incomplete discovery/review input")
		}
		if call, ok := out.(*ModelOutput); ok {
			if packet["source_lines"] != nil || !strings.Contains(prompt, verifiedLineDiscoveryOutput) || packet["category_policy_mapping"] == nil {
				t.Fatal("line binding protocol missing")
			}
			call.Findings = []ModelFinding{{Category: "CM-G05", Evidence: Evidence{File: "main.go", Quote: quote}, Reason: "numeric candidate", Preconditions: "input range unknown", Suggestion: "review desired bounds"}}
		} else {
			out.(*ReviewOutput).Decisions = []ReviewDecision{{ID: "candidate-0001", Disposition: "unresolved", Basis: "not independently established"}}
		}
		return Usage{Requests: 1, InputTokens: 1, OutputTokens: 1, CostKnownUSD: true}, nil
	}
	r, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "large-source-index", Mode: "audit", Model: qualityTestConfig()}, caller)
	if err != nil || calls != 2 || len(r.Quality.EvidenceBindings) != 1 || r.Quality.EvidenceBindings[0].Bound.StartLine != 502 || r.Quality.Candidates[0].Disposition != "unresolved" {
		t.Fatalf("source anchor or review is incomplete: calls=%d err=%v", calls, err)
	}
}
