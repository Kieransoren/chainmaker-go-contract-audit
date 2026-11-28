package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sourceReturnDecision187(c SourceReturnCheck) SourceReturnDecision {
	d := SourceReturnDecision{ID: c.ID, FlowID: c.FlowID, Disposition: "unresolved", Mode: "UNKNOWN", Basis: "无法建立源码自述返回约束与当前路由的唯一绑定。", Preconditions: "仅分析源码，外部业务策略未确认。", Suggestion: "先核对外部需求与实际路由，不自动改变返回行为。"}
	if c.Contract == nil {
		return d
	}
	d.DeclarationID = c.Contract.ID
	d.Mode = c.Contract.Mode
	d.Preconditions = "相对于源码注释声明，假定本次SDK写入成功；未执行目标，外部业务策略未确认。"
	if c.SourceStatus == "RETURN_MISMATCH" {
		d.Disposition = "source_mismatch"
		d.Basis = "源码自述要求原样返回输入，但persist成功固定返回accepted，条件见证与该声明不符。"
		d.Suggestion = "若确认此源码声明，在persist将sdk.Success载荷改为[]byte(value)，保留PutState错误检查并原样返回输入。"
	} else {
		d.Disposition = "source_consistent"
		d.Basis = "成功返回载荷与绑定的源码自述声明相符，仅限该返回关系。"
		d.Suggestion = "保留声明允许的成功返回，并保留SDK错误检查；不据此批准全合约安全。"
	}
	return d
}

func TestV187ReturnReviewMustBindModeAndAllSourceIDs(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, directCopy187, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	checks := SourceReturnChecks(s)
	if len(checks) != 1 {
		t.Fatal(checks)
	}
	valid := sourceReturnDecision187(checks[0])
	for name, mutate := range map[string]func(*SourceReturnDecision){
		"wrong-mode":          func(d *SourceReturnDecision) { d.Mode = "CONSTANT_ACK" },
		"foreign-declaration": func(d *SourceReturnDecision) { d.DeclarationID = "rc_foreign" },
		"foreign-flow":        func(d *SourceReturnDecision) { d.FlowID = "rf_foreign" },
		"wrong-status":        func(d *SourceReturnDecision) { d.Disposition = "source_consistent" },
		"invent-ack-permission": func(d *SourceReturnDecision) {
			d.Basis = "业务声明允许常量确认accepted。"
			d.Suggestion = "不改变成功响应字面量accepted。"
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := valid
			mutate(&d)
			r, e := applySourceReturnReview(s, checks, []SourceReturnDecision{d})
			if e == nil || r[0].Status != "UNRESOLVED" {
				t.Fatal("unsupported business claim accepted", r, e)
			}
		})
	}
	got, err := applySourceReturnReview(s, checks, []SourceReturnDecision{valid})
	if err != nil || got[0].Status != "SOURCE_MISMATCH_REVIEW_REQUIRED" || got[0].Proposal == nil {
		t.Fatal(got, err)
	}
}

func TestV187CandidateCannotInventAcknowledgementPermission(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	flows := SourceResponsePayloadFlows(s)
	if len(flows) != 1 {
		t.Fatal(flows)
	}
	f := Finding{Category: "CM-G03", Evidence: flows[0].CallerDefinition, Reason: "persist成功固定返回accepted，业务声明允许常量确认。", Suggestion: "删除历史并不改变成功响应字面量accepted。"}
	if got := sourceReturnFieldFailures(s, f, ""); len(got) == 0 {
		t.Fatal("invented source business permission accepted")
	}
	f.Reason = "persist固定返回accepted，与源码自述的输入回显不符。"
	f.Suggestion = "删除历史并令value:=raw；将persist的sdk.Success载荷改为[]byte(value)，保留PutState错误检查。"
	if got := sourceReturnFieldFailures(s, f, ""); len(got) != 0 {
		t.Fatal("correct echo repair refused", got)
	}
}

func TestV187PureReturnMismatchRunsReviewInTheUnifiedEntry(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, directCopy187, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	checks := SourceReturnChecks(s)
	if len(checks) != 1 {
		t.Fatal(checks)
	}
	dir := t.TempDir()
	for _, f := range s.Manifest.Files {
		p := filepath.Join(dir, f.Path)
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(p, f.Data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	calls := 0
	caller := func(_ context.Context, _ ModelConfig, p string, in, out interface{}) (Usage, error) {
		calls++
		if calls == 1 {
			out.(*ModelOutput).Findings = []ModelFinding{}
			return Usage{Requests: 1}, nil
		}
		if !strings.Contains(string(JSON(in)), "source_return_checks") {
			t.Fatal("return topic absent from actual review input")
		}
		v := out.(*ReviewOutput)
		v.Decisions = []ReviewDecision{}
		v.SourceReturnDecisions = []SourceReturnDecision{sourceReturnDecision187(checks[0])}
		return Usage{Requests: 1}, nil
	}
	r, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "pure-return", Mode: "audit", Model: qualityTestConfig()}, caller)
	if err != nil || calls != 2 || len(r.Findings) != 0 || len(r.Quality.SourceReturns) != 1 || r.Quality.SourceReturns[0].Status != "SOURCE_MISMATCH_REVIEW_REQUIRED" || r.Quality.Execution != "COMPLETE" || r.Gate != "REVIEW_REQUIRED" || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Quality.SourceExecuted {
		t.Fatal("unified review skipped or approved pure return", err, calls, r.Quality)
	}
	if !strings.Contains(Markdown(r), "源码自述返回约束") {
		t.Fatal("pure return mismatch absent from saved Markdown")
	}
}

func TestV187AcknowledgementModeDoesNotPermitAdviceToEchoInput(t *testing.T) {
	s := returnFixture187(t, ackDeclaration187, canonicalRouter187, directCopy187, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	checks := SourceReturnChecks(s)
	if len(checks) != 1 {
		t.Fatal(checks)
	}
	d := sourceReturnDecision187(checks[0])
	d.Suggestion = "保留PutState错误检查，将成功响应改为sdk.Success([]byte(value))，回显本次输入。"
	got, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d})
	if err == nil || got[0].Status != "UNRESOLVED" {
		t.Fatal("correct mode but contradictory repair accepted", got, err)
	}
	d.Suggestion = "保留明确允许的accepted成功响应，不要改为回显输入；保留PutState错误检查。"
	if got, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err != nil {
		t.Fatal("correct prohibition rejected", got, err)
	}
}
