package audit

import (
	"context"
	"strings"
	"testing"
)

const reviewWriteFixture = `package example
import (
  "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
  "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
)
type Catalog struct{}
func (c *Catalog) save() protogo.Response {
  err := sdk.Instance.PutStateByte("items", "record", nil)
  if err != nil { return sdk.Error("save failed") }
  return sdk.Success(nil)
}`

const missingCheckExample = "存证合约在写入状态数据库时，没有检查写入操作是否成功。如果写入失败，合约将不会返回错误。"

func TestReviewCheckedWriteEvidenceIsOperationBound(t *testing.T) {
	_, s := testDetectionSnapshot(t, reviewWriteFixture, "", "v2.3.4")
	checks := discoveryWriteChecks(s)
	if len(checks) != 1 {
		t.Fatalf("want one adjacent checked write: %+v", checks)
	}
	s.checkedSDKWrites = &checks
	w := checks[0]
	for _, test := range []struct {
		name, category, reason string
		evidence               Evidence
		want                   bool
	}{
		{"recorded denial", "CM-G03", missingCheckExample, w.Write, true},
		{"recorded write operation wording", "CM-G03", "存证合约在写入状态数据库时，没有检查写操作是否成功。", w.Write, true},
		{"write operation wording about another concern", "CM-G06", "写操作前没有检查签名调用者的角色。", w.Write, false},
		{"write operation wording in a conditional", "CM-G03", "如果没有检查写操作是否成功，才需要修复。", w.Write, false},
		{"write operation wording in a quotation", "CM-G03", `“没有检查写操作是否成功”与实际错误分支不符。`, w.Write, false},
		{"different citation", "CM-G03", missingCheckExample, w.Reject, false},
		{"independent permission question", "CM-G06", "检查顺序需与入口的签名鉴权要求核对。", w.Write, false},
		{"independent cross-contract question", "CM-G07", "该写入的调用顺序需要额外核实。", w.Write, false},
		{"quoted prior denial", "CM-G03", `“没有检查写入操作是否成功”与实际错误分支不符。`, w.Write, false},
		{"hypothetical", "CM-G03", "如果没有检查写入操作是否成功，才需要修复。", w.Write, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := Finding{Category: test.category, Evidence: test.evidence, Reason: test.reason}
			got := strings.Contains(strings.Join(candidateChecks(s, f, detectionSDKForSnapshot(s)), " "), checkedWriteContradiction)
			if got != test.want {
				t.Fatalf("checked write contradiction got %v, want %v", got, test.want)
			}
		})
	}
	_, withNested := testDetectionSnapshot(t, strings.Replace(reviewWriteFixture, `"record", nil`, `"record", transform()`, 1), "", "v2.3.4")
	nested := discoveryWriteChecks(withNested)
	if len(nested) != 1 {
		t.Fatal("outer write control-flow fact missing")
	}
	withNested.checkedSDKWrites = &nested
	if _, bound := checkedWriteForReview(withNested, Finding{Evidence: nested[0].Write}); bound {
		t.Fatal("ambiguous nested expression was attached to a single write")
	}
}

func TestReviewCheckedWriteContractThroughUnifiedAudit(t *testing.T) {
	dir, s := testDetectionSnapshot(t, reviewWriteFixture, "", "v2.3.4")
	check := discoveryWriteChecks(s)[0]
	const checkedBasis = "合约在写入状态数据库后检查写操作是否成功，并在失败时返回错误。"
	for _, test := range []struct {
		name, originalReason, disposition, basis string
	}{
		{"retained-denial", missingCheckExample, "accept", missingCheckExample},
		{"positive-basis-does-not-replace-denial", "合约在写入状态数据库时，没有检查写操作是否成功。", "accept", checkedBasis},
		{"source-supported-withdrawal", missingCheckExample, "withdraw", checkedBasis + "该候选应撤销。"},
	} {
		t.Run(test.name, func(t *testing.T) {
			reviews := 0
			caller := func(_ context.Context, _ ModelConfig, _ string, input, output interface{}) (Usage, error) {
				switch out := output.(type) {
				case *ModelOutput:
					out.Findings = []ModelFinding{{Category: "CM-G03", Evidence: check.Write, Reason: test.originalReason, Preconditions: "执行写入。", Suggestion: "补充写入错误检查。"}}
				case *ReviewOutput:
					reviews++
					item := input.(map[string]interface{})["candidates"].([]map[string]interface{})[0]
					if item["host_checked_sdk_write"] != check {
						t.Fatal("local checked-write evidence missing from candidate input")
					}
					d := ReviewDecision{ID: item["candidate_id"].(string), Disposition: test.disposition, Basis: test.basis, Claims: []EvidenceClaim{}}
					out.Decisions = []ReviewDecision{d}
				default:
					t.Fatalf("unexpected output type %T", output)
				}
				return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
			}
			r, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "write-review", Mode: "audit", Model: qualityTestConfig()}, caller)
			if err != nil || reviews == 0 || r.Quality == nil || len(r.Quality.Candidates) != 1 {
				t.Fatalf("audit failed to reach review: %v, reviews=%d", err, reviews)
			}
			c := r.Quality.Candidates[0]
			if test.disposition == "withdraw" {
				if c.Disposition != "withdraw" || len(r.Findings) != 0 || r.Quality.Execution != "COMPLETE" {
					t.Fatalf("source-supported withdrawal failed: %s %s", c.Disposition, r.Quality.Execution)
				}
			} else if c.Disposition != "unresolved" || !strings.Contains(strings.Join(c.Checks, " "), checkedWriteContradiction) || r.Quality.Execution != "PARTIAL" {
				t.Fatalf("false accept passed: %s %v", c.Disposition, c.Checks)
			}
		})
	}
}
