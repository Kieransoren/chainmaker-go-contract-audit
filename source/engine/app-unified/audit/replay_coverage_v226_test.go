package audit

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

const markerOnlyReturn226 = `return sdk.Success([]byte(value))`

func replaySnapshot226(t *testing.T, body string, transform func(string) string) (string, Snapshot, Snapshot) {
	t.Helper()
	dir, original := businessFixture(t, body)
	if transform != nil {
		for _, f := range original.Manifest.Files {
			if strings.HasSuffix(f.Path, ".go") {
				if err := AtomicWrite(filepath.Join(dir, f.Path), []byte(transform(string(f.Data)))); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	get := func(legacy bool) Snapshot {
		// This helper compares original225/226 source bytes, before237 provenance fields.
		session := &unifiedSession{q: Request{Path: dir, LegacyReplayOriginForEvaluation: true, LegacyReplayCoverageForEvaluation: legacy}, r: Report{Quality: &QualityReport{}}}
		if err := snapshotStage(context.Background(), session); err != nil {
			t.Fatal(err)
		}
		return session.source
	}
	return dir, get(true), get(false)
}

func decision226(c BusinessCheck) BusinessDecision {
	d := BusinessDecision{ID: c.ID, Disposition: "source_consistent", Basis: "源码在写入前读取并拒绝非空标记。", Preconditions: "仅对声明函数的源码形状成立，尚未执行源码和验证链上提交。", Suggestion: "保留重复拒绝顺序及全部SDK错误处理。", EvidenceIDs: []string{c.ID}}
	if c.SourceStatus == "DECLARED_GUARD_MISSING" {
		d.Disposition = "candidate_violation"
		d.Basis = "所示空字符串输入在相关状态读取为空且SDK错误为nil的有界条件下，写入空标记并到达成功返回，无法建立声明的非空标记。"
		d.Preconditions = "仅指源码绑定的输入反例，假设SDK读写返回nil错误且相关读取为空；外部可达性和链上提交均未验证。"
		d.Suggestion = `采用非空常量标记 PutState("used",receiptID,"1")，保留原输入含义、重复拒绝顺序及全部SDK错误处理和失败返回。`
	}
	for _, cause := range c.Causes {
		d.CauseIDs = append(d.CauseIDs, cause.ID)
		if !strings.Contains("|"+strings.Join(d.RepairActions, "|")+"|", "|"+cause.Repair+"|") {
			d.RepairActions = append(d.RepairActions, cause.Repair)
		}
	}
	return d
}

func TestV226MarkerOnlyPatternsAndImmutableDynamicValues(t *testing.T) {
	empty := strings.Replace(businessMark, `"1"`, `""`, 1)
	dynamic := strings.Replace(businessMark, `"1"`, `value`, 1)
	idMarker := strings.Replace(businessMark, `"1"`, `receiptID`, 1)
	for _, tc := range []struct {
		name, body, want, path string
	}{
		{"literal_marker_only", businessRead + businessMark + markerOnlyReturn226, "GUARD_AND_MARKER_PRESENT", ""},
		{"literal_empty_marker_only", businessRead + empty + markerOnlyReturn226, "DECLARED_GUARD_MISSING", ""},
		{"missing_read_marker_only", businessMark + markerOnlyReturn226, "DECLARED_GUARD_MISSING", ""},
		{"dynamic_empty_marker_only", businessRead + dynamic + markerOnlyReturn226, "DECLARED_GUARD_MISSING", markerEmptyStatus226},
		{"dynamic_empty_with_business_write", businessRead + dynamic + businessWrite, "DECLARED_GUARD_MISSING", markerEmptyStatus226},
		{"dynamic_guard_equal", `if value==""{return sdk.Error("empty")};` + businessRead + dynamic + markerOnlyReturn226, "GUARD_AND_MARKER_PRESENT", markerNonemptyStatus226},
		{"dynamic_guard_length", `if len(value)==0{return sdk.Error("empty")};` + businessRead + dynamic + markerOnlyReturn226, "GUARD_AND_MARKER_PRESENT", markerNonemptyStatus226},
		{"dynamic_guard_reversed", `if ""==value{return sdk.Error("empty")};` + businessRead + dynamic + markerOnlyReturn226, "GUARD_AND_MARKER_PRESENT", markerNonemptyStatus226},
		{"dynamic_guard_or", `if value==""||receiptID==""{return sdk.Error("empty")};` + businessRead + dynamic + markerOnlyReturn226, "GUARD_AND_MARKER_PRESENT", markerNonemptyStatus226},
		{"conditional_guard_not_universal", `if value==""&&receiptID!=""{return sdk.Error("empty")};` + businessRead + dynamic + markerOnlyReturn226, "DECLARED_GUARD_MISSING", markerEmptyStatus226},
		{"dead_guard", `if false&&value==""{return sdk.Error("empty")};` + businessRead + dynamic + markerOnlyReturn226, "DECLARED_GUARD_MISSING", markerEmptyStatus226},
		{"guard_after_write_cannot_prove_nonempty", businessRead + dynamic + `if value==""{return sdk.Error("late")};` + markerOnlyReturn226, "UNSUPPORTED_FLOW", ""},
		{"identifier_marker_empty", businessRead + idMarker + markerOnlyReturn226, "DECLARED_GUARD_MISSING", markerEmptyStatus226},
		{"identifier_marker_guarded", `if receiptID==""{return sdk.Error("empty")};` + businessRead + idMarker + markerOnlyReturn226, "GUARD_AND_MARKER_PRESENT", markerNonemptyStatus226},
		{"write_before_guard_still_violation", businessMark + businessRead + markerOnlyReturn226, "DECLARED_GUARD_MISSING", ""},
		{"read_without_duplicate_rejection", `used,e:=sdk.Instance.GetState("used",receiptID);if e!=nil{return sdk.Error(e.Error())};` + dynamic + markerOnlyReturn226, "DECLARED_GUARD_MISSING", markerEmptyStatus226},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, old, next := replaySnapshot226(t, tc.body, nil)
			before, after := checkReplayRequirements(old), checkReplayRequirements(next)
			if len(before) != 1 || len(after) != 1 || before[0].SourceStatus != "UNSUPPORTED_FLOW" || after[0].SourceStatus != tc.want {
				t.Fatalf("before=%s after=%s", JSON(before), JSON(after))
			}
			c := after[0]
			if tc.want == "UNSUPPORTED_FLOW" {
				if c.ToolVersion != ReplayToolVersion || c.MarkerInputPath226 != nil {
					t.Fatal("unknown flow expanded", string(JSON(c)))
				}
				return
			}
			if c.ToolVersion != ReplayCoverageVersion226 || !boundReplayCheckVersion226(next, c) || c.ID == before[0].ID || !strings.Contains(c.Scope, "no") && !strings.Contains(c.Scope, "No") {
				t.Fatal("new coverage lacks separate source binding/scope")
			}
			if tc.path != "" {
				p := c.MarkerInputPath226
				if p == nil || p.Status != tc.path || p.SourceDigest != next.Digest || ValidateEvidence(next, p.MarkerWrite) != nil || ValidateEvidence(next, p.Function) != nil {
					t.Fatal("path evidence missing", string(JSON(c)))
				}
				if p.Status == markerEmptyStatus226 && (p.AdmittedInputs[p.ValueParameter] != "" || c.MarkerInputDomain222 == nil) {
					t.Fatal("empty-value countermodel not bound")
				}
				if p.Status == markerNonemptyStatus226 && (p.NonemptyGuard == nil || ValidateEvidence(next, *p.NonemptyGuard) != nil || p.NonemptyGuard.Start >= p.MarkerWrite.Start) {
					t.Fatal("guard not before marker write")
				}
			}
			d := decision226(c)
			out, err := applyBusinessReview(next, after, []BusinessDecision{d}, sdkReference(next))
			if err != nil || len(out) != 1 || out[0].Status == "UNRESOLVED" {
				t.Fatalf("source-consistent scoped review rejected: %v %s", err, JSON(out))
			}
		})
	}
}

func TestV226ReplayDiversityAndConservativeBoundaries(t *testing.T) {
	dynamic := strings.Replace(businessMark, `"1"`, `value`, 1)
	for _, tc := range []struct {
		name, body, want string
		transform        func(string) string
	}{
		{"split_parameters", businessRead + businessMark + markerOnlyReturn226, "GUARD_AND_MARKER_PRESENT", func(s string) string {
			return strings.Replace(s, "receiptID,value string", "receiptID string,value string", 1)
		}},
		{"sdk_alias", businessRead + dynamic + markerOnlyReturn226, "DECLARED_GUARD_MISSING", func(s string) string {
			s = strings.Replace(s, `"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"`, `cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"`, 1)
			return strings.ReplaceAll(s, "sdk.", "cm.")
		}},
		{"receiver", businessRead + dynamic + markerOnlyReturn226, "DECLARED_GUARD_MISSING", func(s string) string {
			s = strings.Replace(s, "func InvokeContract", "type Contract struct{}\nfunc (c *Contract) InvokeContract", 1)
			s = strings.Replace(s, `return settle("receipt","value")`, `return c.settle("receipt","value")`, 1)
			return strings.Replace(s, "func settle", "func (c *Contract) settle", 1)
		}},
		{"transparent_read_literal", strings.Replace(businessRead, `sdk.Instance.GetState("used",receiptID)`, `readReceipt(receiptID)`, 1) + businessMark + markerOnlyReturn226, "GUARD_AND_MARKER_PRESENT", func(s string) string {
			return s + `;func readReceipt(id string)(string,error){return sdk.Instance.GetState("used",id)}`
		}},
		{"transparent_read_dynamic_unproved", strings.Replace(businessRead, `sdk.Instance.GetState("used",receiptID)`, `readReceipt(receiptID)`, 1) + dynamic + markerOnlyReturn226, "UNSUPPORTED_FLOW", func(s string) string {
			return s + `;func readReceipt(id string)(string,error){return sdk.Instance.GetState("used",id)}`
		}},
		{"parameter_mutation", `value="x";` + businessRead + dynamic + markerOnlyReturn226, "UNSUPPORTED_FLOW", nil},
		{"identifier_alias", `other:=receiptID;` + businessRead + dynamic + markerOnlyReturn226, "UNSUPPORTED_FLOW", nil},
		{"address_escape", `_=&value;` + businessRead + dynamic + markerOnlyReturn226, "UNSUPPORTED_FLOW", nil},
		{"closure", `func(){value="x"}();` + businessRead + dynamic + markerOnlyReturn226, "UNSUPPORTED_FLOW", nil},
		{"unknown_guard", `if custom(value){return sdk.Error("unknown")};` + businessRead + dynamic + markerOnlyReturn226, "UNSUPPORTED_FLOW", nil},
		{"unknown_expression", businessRead + strings.Replace(dynamic, `receiptID,value`, `receiptID,unknown(value)`, 1) + markerOnlyReturn226, "UNSUPPORTED_FLOW", nil},
		{"unhandled_read_error", strings.Replace(businessRead, `if e!=nil{return sdk.Error(e.Error())};`, ``, 1) + dynamic + markerOnlyReturn226, "UNSUPPORTED_FLOW", nil},
		{"unhandled_write_error", businessRead + `sdk.Instance.PutState("used",receiptID,value);` + markerOnlyReturn226, "UNSUPPORTED_FLOW", nil},
		{"duplicate_marker_write", businessRead + dynamic + dynamic + markerOnlyReturn226, "UNSUPPORTED_FLOW", nil},
		{"different_marker_key", businessRead + strings.Replace(dynamic, `"used",receiptID`, `"used","other"`, 1) + markerOnlyReturn226, "DECLARED_GUARD_MISSING", nil},
		{"different_namespace", businessRead + strings.Replace(dynamic, `"used",receiptID`, `"other",receiptID`, 1) + markerOnlyReturn226, "DECLARED_GUARD_MISSING", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, s := replaySnapshot226(t, tc.body, tc.transform)
			checks := checkReplayRequirements(s)
			if len(checks) != 1 || checks[0].SourceStatus != tc.want {
				t.Fatalf("want %s, got %s", tc.want, JSON(checks))
			}
			if tc.want == "UNSUPPORTED_FLOW" {
				d := decision226(checks[0])
				out, err := applyBusinessReview(s, checks, []BusinessDecision{d}, sdkReference(s))
				if err == nil || out[0].Status != "UNRESOLVED" || !strings.Contains(string(JSON(out)), "BUSINESS_SOURCE_FLOW_UNSUPPORTED") || strings.Contains(string(JSON(out)), "BUSINESS_REVIEW_EVIDENCE_IDS_MISMATCH") {
					t.Fatal("unsupported flow promoted or misdiagnosed", err, string(JSON(out)))
				}
			}
		})
	}
}

func TestV226DynamicMarkerAdviceCountermodelsAndTamperRejection(t *testing.T) {
	dynamic := strings.Replace(businessMark, `"1"`, `value`, 1)
	for _, tc := range []struct {
		name, expr     string
		guard, blocked bool
	}{
		{"constant", `"1"`, false, false},
		{"empty", `""`, false, true},
		{"payload_can_empty", `value`, false, true},
		{"id_can_empty", `receiptID`, false, true},
		{"guarded_id", `receiptID`, true, false},
		{"literal_prefix", `"tag|"+value`, false, false},
		{"wrong_namespace", `"1"`, false, true},
		{"wrong_sdk", `"1"`, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			guard := ""
			if tc.guard {
				guard = `if receiptID==""{return sdk.Error("empty")};`
			}
			_, _, s := replaySnapshot226(t, guard+businessRead+dynamic+markerOnlyReturn226, nil)
			c := checkReplayRequirements(s)[0]
			d := decision226(c)
			d.Suggestion = `使用非空标记 PutState("used",receiptID,` + tc.expr + `)，保留错误处理。`
			if tc.name == "wrong_namespace" {
				d.Suggestion = strings.Replace(d.Suggestion, `"used"`, `"other"`, 1)
			}
			if tc.name == "wrong_sdk" {
				d.Suggestion = strings.Replace(d.Suggestion, `PutState`, `other.Instance.PutState`, 1)
			}
			out, err := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
			if (err != nil) != tc.blocked || len(out) != 1 || len(out[0].MarkerAdvice222) == 0 || out[0].MarkerAdvice222[0].Policy != "source-bound-nonempty-marker-advice/1.1" {
				t.Fatalf("blocked want%t err=%v %s", tc.blocked, err, JSON(out))
			}
		})
	}
	for _, kind := range []string{"source_bytes", "source_digest", "policy", "function_evidence", "write_evidence", "countermodel", "value_parameter", "check_id", "version", "source_guard", "missing_path", "path_status", "path_digest"} {
		t.Run("tamper_"+kind, func(t *testing.T) {
			_, _, s := replaySnapshot226(t, businessRead+dynamic+markerOnlyReturn226, nil)
			c := checkReplayRequirements(s)[0]
			d := decision226(c)
			switch kind {
			case "source_bytes":
				s.Manifest.Files[0].Data = append(s.Manifest.Files[0].Data, ' ')
			case "source_digest":
				s.Digest = "forged"
			case "policy":
				s.Policy.Replays[c.Function] = ReplayRequirement{Identifier: "value", Namespace: "used"}
			case "function_evidence":
				copy := *c.Evidence
				copy.Quote = "fake"
				c.Evidence = &copy
			case "write_evidence":
				c.MarkerInputPath226.MarkerWrite.Quote = "fake"
			case "countermodel":
				c.MarkerInputPath226.AdmittedInputs["value"] = "nonempty"
			case "value_parameter":
				c.MarkerInputPath226.ValueParameter = "receiptID"
			case "check_id":
				c.ID += "forged"
				d.ID = c.ID
				d.EvidenceIDs = []string{c.ID}
			case "version":
				c.ToolVersion = ReplayToolVersion
			case "source_guard":
				c.MarkerInputPath226.NonemptyGuard = c.Evidence
			case "missing_path":
				c.MarkerInputPath226 = nil
			case "path_status":
				c.MarkerInputPath226.Status = markerNonemptyStatus226
			case "path_digest":
				c.MarkerInputPath226.SourceDigest = "forged"
			}
			out, err := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
			if err == nil || len(out) != 1 || out[0].Status != "UNRESOLVED" {
				t.Fatal("tampered source proof accepted", kind, string(JSON(out)))
			}
		})
	}
}

func TestV226PreciseBusinessFailureReasonsAndLegacyBytes(t *testing.T) {
	for _, tc := range []struct {
		name, check string
		change      func(*BusinessDecision)
	}{
		{"ids", "BUSINESS_REVIEW_EVIDENCE_IDS_MISMATCH", func(d *BusinessDecision) { d.EvidenceIDs = []string{"wrong"} }},
		{"unresolved", "BUSINESS_MODEL_UNRESOLVED", func(d *BusinessDecision) { d.Disposition = "unresolved" }},
		{"disposition", "BUSINESS_REVIEW_DISPOSITION_SOURCE_MISMATCH", func(d *BusinessDecision) { d.Disposition = "candidate_violation" }},
		{"invalid", "BUSINESS_REVIEW_DISPOSITION_INVALID", func(d *BusinessDecision) { d.Disposition = "complete" }},
		{"empty_text", "BUSINESS_REVIEW_TEXT_INVALID:basis", func(d *BusinessDecision) { d.Basis = " " }},
		{"sdk", "BUSINESS_REVIEW_SDK_TEXT_INVALID:suggestion", func(d *BusinessDecision) {
			d.Suggestion = "使用sdk.Instance.GetCommittedState读取，并检查错误。"
		}},
		{"execution", "BUSINESS_REVIEW_UNVERIFIED_EXECUTION_CLAIM:basis", func(d *BusinessDecision) { d.Basis = "补丁已验证" }},
		{"error_handling", "BUSINESS_REVIEW_ERROR_HANDLING_UNSPECIFIED", func(d *BusinessDecision) { d.Suggestion = "保留GetState和PutState。" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, old, s := replaySnapshot226(t, businessRead+businessMark+businessWrite, nil)
			oldChecks, checks := checkReplayRequirements(old), checkReplayRequirements(s)
			if string(JSON(oldChecks)) != string(JSON(checks)) {
				t.Fatal("old supported source context changed")
			}
			c := checks[0]
			d := decision226(c)
			tc.change(&d)
			out, err := applyBusinessReview(s, checks, []BusinessDecision{d}, sdkReference(s))
			if err == nil || !strings.Contains(strings.Join(out[0].Checks, "|"), tc.check) || strings.Contains(string(JSON(out)), "BUSINESS_REVIEW_NOT_SOURCE_BOUND") {
				t.Fatal("precise failure missing", err, string(JSON(out)))
			}
			if tc.name != "ids" && strings.Contains(strings.Join(out[0].Checks, "|"), "BUSINESS_REVIEW_EVIDENCE_IDS_MISMATCH") {
				t.Fatal("non-ID error mislabeled as ID mismatch")
			}
			legacyOut, legacyErr := applyBusinessReview(old, oldChecks, []BusinessDecision{d}, sdkReference(old))
			if legacyErr == nil || !strings.Contains(strings.Join(legacyOut[0].Checks, "|"), "BUSINESS_REVIEW_NOT_SOURCE_BOUND") || strings.Contains(string(JSON(legacyOut)), tc.check) {
				t.Fatal("private225 diagnostic changed", legacyErr, string(JSON(legacyOut)))
			}
		})
	}
}

func TestV226WholeRunSavedEvidenceAndNoExecutionApproval(t *testing.T) {
	dynamic := strings.Replace(businessMark, `"1"`, `value`, 1)
	for _, tc := range []struct {
		name, body, expression, want string
		legacy                       bool
	}{
		{"safe_marker_only", businessRead + businessMark + markerOnlyReturn226, "", "COMPLETE", false},
		{"dynamic_good_advice", businessRead + dynamic + markerOnlyReturn226, `"1"`, "COMPLETE", false},
		{"dynamic_bad_advice", businessRead + dynamic + markerOnlyReturn226, `receiptID`, "PARTIAL", false},
		{"original225_unknown", businessRead + dynamic + markerOnlyReturn226, "", "PARTIAL", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _, s := replaySnapshot226(t, tc.body, nil)
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, prompt string, input, output interface{}) (Usage, error) {
				calls++
				if prompt == discoveryContract {
					output.(*ModelOutput).Findings = []ModelFinding{}
					return Usage{Requests: 1}, nil
				}
				data := input.(map[string]interface{})
				checks := data["business_checks"].([]BusinessCheck)
				_, hasNew := data["business_marker_obligations226"]
				if hasNew == tc.legacy || len(checks) != 1 {
					t.Fatal("wrong source-conditional review context")
				}
				d := decision226(checks[0])
				if tc.legacy {
					d.Disposition = "unresolved"
				}
				if tc.expression != "" {
					d.Suggestion = `采用非空标记PutState("used",receiptID,` + tc.expression + `)，保留错误处理与失败返回。`
				}
				output.(*ReviewOutput).Decisions = []ReviewDecision{}
				output.(*ReviewOutput).BusinessDecisions = []BusinessDecision{d}
				return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
			}
			store := Store{Root: t.TempDir()}
			r, err := runUnified(context.Background(), store, Request{Path: dir, Project: "replay226", Mode: "audit", Model: qualityTestConfig(), LegacyReplayCoverageForEvaluation: tc.legacy, DisableReviewRepairForEvaluation: true}, caller)
			if err != nil || calls != 2 || r.Quality.Execution != tc.want || r.Gate != "REVIEW_REQUIRED" || r.Quality.SourceExecuted || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" {
				t.Fatalf("err=%v calls=%d report=%s", err, calls, JSON(r))
			}
			loaded, raw, err := store.Load(r.ID)
			var typed Report
			if err != nil || json.Unmarshal(raw, &typed) != nil || loaded.Quality.Execution != tc.want || typed.SourceDigest != s.Digest {
				t.Fatal("saved source/report binding", err)
			}
			if !tc.legacy && tc.expression != "" && typed.Quality.BusinessChecks[0].MarkerInputPath226 == nil {
				t.Fatal("saved conditional path absent")
			}
		})
	}
}
