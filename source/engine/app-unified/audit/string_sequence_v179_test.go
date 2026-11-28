package audit

import (
	"context"
	"strings"
	"testing"
)

func sequenceFixture(t *testing.T, body string) (Snapshot, ReviewDecisionConstraint) {
	t.Helper()
	s := decisionFixture(t, body, false, "")
	s.stringSequencesEnabled = true
	s.decisionProofs = buildDecisionProofs(s)
	for _, c := range s.decisionProofs.constraints {
		if c.Sequence != nil {
			return s, c
		}
	}
	t.Fatal("sequence not proved", s.decisionProofs)
	return s, ReviewDecisionConstraint{}
}

func TestV179SequenceCalculatesEmptyNonemptyAndFailedPriorWrite(t *testing.T) {
	s, c := sequenceFixture(t, emptyPriorBody)
	if len(c.Sequence.Cases) != 4 || len(c.Sequence.Required) != 2 || c.SourceDigest != s.Digest {
		t.Fatal(c)
	}
	for i, want := range []string{":current", "prior:current", ":current", "prior:current"} {
		x := c.Sequence.Cases[i]
		second := x.Steps[1]
		if second.Written != want || second.Returned == nil || *second.Returned != want || second.After["cache"] != "current" {
			t.Fatal(x)
		}
		if i == 2 && (x.Steps[0].Returned != nil || x.Steps[0].WriteSucceeds || x.Steps[0].After["cache"] != "") {
			t.Fatal("error branch/state incorrect", x)
		}
		if i == 3 && (x.Steps[0].Returned != nil || x.Steps[0].After["cache"] != "prior") {
			t.Fatal("assignment before failed SDK write lost", x)
		}
	}
	// A literal slash is not labeled a business vulnerability by the tool.
	_, prefix := sequenceFixture(t, strings.Replace(emptyPriorBody, `prior+":"+raw`, `prior+"/"+raw`, 1))
	if *prefix.Sequence.Cases[0].Steps[1].Returned != "/current" {
		t.Fatal(prefix)
	}
}

func TestV179SequenceRefusesUnknownScopeAndDifferentNonemptyPayloads(t *testing.T) {
	for _, body := range []string{
		emptyPriorBody + `func other()string{return cache}`,
		strings.Replace(emptyPriorBody, "prior:=cache", `if raw==""{return cm.Error("empty")};prior:=cache`, 1),
		strings.Replace(emptyPriorBody, "prior:=cache", "prior:=unknown()", 1),
		strings.Replace(emptyPriorBody, "[]byte(value)", `[]byte(prior+prior+":"+raw)`, 1),
	} {
		s := decisionFixture(t, body, false, "")
		s.stringSequencesEnabled = true
		for _, c := range buildDecisionProofs(s).constraints {
			if c.Sequence != nil {
				t.Fatal("unproved path", c)
			}
		}
	}
}

func TestV179CaseSelectionBindsCandidateAndPreservesModelProse(t *testing.T) {
	s, c := sequenceFixture(t, emptyPriorBody)
	f := Finding{Category: "CM-G03", Evidence: c.ZeroValue.Globals[0], Preconditions: "前次成功写入某值，第二次必非空。"}
	d := ReviewDecision{Disposition: "accept", PreconditionCases: c.Sequence.Required}
	b, checks := bindSequencePreconditions(s, f, d)
	if len(checks) > 0 || b == nil || b.ModelText != f.Preconditions || b.Actor != "HOST_SOURCE_VERIFIER" || b.SourceDigest != s.Digest || !strings.Contains(b.Text, `":current"`) || !strings.Contains(b.Text, `"prior:current"`) || strings.Contains(b.Text, "第二次必非空") {
		t.Fatal(b, checks)
	}
	for _, ids := range [][]string{nil, {c.Sequence.Required[0]}, {c.Sequence.Required[0], c.Sequence.Required[0]}, {"sc_foreign", c.Sequence.Required[1]}, {c.Sequence.Required[0], c.Sequence.Required[1], c.Sequence.Required[0], c.Sequence.Required[1], c.Sequence.Required[0]}} {
		d.PreconditionCases = ids
		if b, checks := bindSequencePreconditions(s, f, d); b != nil || len(checks) == 0 {
			t.Fatal(ids, b, checks)
		}
	}
	other, _ := sequenceFixture(t, strings.Replace(emptyPriorBody, `":"`, `"/"`, 1))
	d.PreconditionCases = c.Sequence.Required
	if b, checks := bindSequencePreconditions(other, f, d); b != nil || len(checks) == 0 {
		t.Fatal("cross-source selection accepted")
	}
}

func TestV179ReviewRendersConditionsWithoutChangingAIReasonOrApproval(t *testing.T) {
	s, c := sequenceFixture(t, emptyPriorBody)
	f := Finding{ID: "fixture-finding", Category: "CM-G03", Evidence: c.ZeroValue.Globals[0], Reason: "历史值影响本次写入。", Preconditions: "前次成功写入某值，第二次必非空。", Suggestion: "移除历史变量，使用当前输入；保留record中save返回错误的检查。"}
	d := ReviewDecision{ID: "candidate-0001", Disposition: "accept", Basis: "读取旧cache发生在覆盖之前，成功路径写入与返回包含历史前缀。", PreconditionCases: c.Sequence.Required}
	for _, o := range factsFor(s).Orders {
		if factOverlaps(o.Evidence, f.Evidence) {
			v := o.AssignmentBeforeCall
			d.Claims = append(d.Claims, EvidenceClaim{FactID: o.ID, Kind: "assignment_order", Before: &v})
		}
	}
	x, e := applyReview(s, []CandidateRecord{{ID: d.ID, Original: f, Draft: f}}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if e != nil || x[0].Disposition != "accept" || x[0].PreconditionBinding == nil || x[0].Draft.Preconditions != f.Preconditions || x[0].Draft.Reason != f.Reason {
		t.Fatal(e, x)
	}
	d.PreconditionCases = nil
	x, e = applyReview(s, []CandidateRecord{{ID: d.ID, Original: f, Draft: f}}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if e != nil || x[0].Disposition != "unresolved" || x[0].PreconditionBinding != nil {
		t.Fatal(e, x)
	}
}

func TestV179LegacyDoesNotPublishOrRequireSequenceCases(t *testing.T) {
	s := decisionFixture(t, emptyPriorBody, false, "")
	for _, c := range buildDecisionProofs(s).constraints {
		if c.Sequence != nil {
			t.Fatal(c)
		}
	}
	s.stringSequencesEnabled = true
	s.legacyScopedText = true
	for _, c := range buildDecisionProofs(s).constraints {
		if c.Sequence != nil {
			t.Fatal(c)
		}
	}
}

func TestV179ConstantGlobalUpdateIsNotAssumedToBeTheInput(t *testing.T) {
	_, c := sequenceFixture(t, strings.Replace(emptyPriorBody, "cache=raw", `cache="fixed"`, 1))
	for _, item := range c.Sequence.Cases {
		if item.Steps[1].Before["cache"] != "fixed" || *item.Steps[1].Returned != "fixed:current" {
			t.Fatal(item)
		}
	}
	if strings.Contains(sequencePreconditions(c), "空输入的成功调用不能保证历史值非空") {
		t.Fatal("unsupported universal statement")
	}
}

func TestV179SequenceBudgetLeavesLargePayloadUnknown(t *testing.T) {
	body := strings.Replace(emptyPriorBody, `prior+":"+raw`, `prior+"`+strings.Repeat("x", 2000)+`"+raw`, 1)
	s := decisionFixture(t, body, false, "")
	s.stringSequencesEnabled = true
	for _, c := range buildDecisionProofs(s).constraints {
		if c.Sequence != nil {
			t.Fatal("large input packet was not bounded")
		}
	}
}

func TestV179ContentEditClearsBindingAndPreservesTheParent(t *testing.T) {
	dir, _ := qualityFixture(t, "package p\nimport \"time\"\nfunc f()int64{return time.Now().Unix()}\n")
	store := Store{Root: t.TempDir()}
	r, e := Run(context.Background(), store, Request{Path: dir, Project: "binding correction", Mode: "audit", Model: ModelConfig{Kind: "mock"}})
	if e != nil {
		t.Fatal(e)
	}
	source, e := store.Source(r.ID)
	if e != nil {
		t.Fatal(e)
	}
	r.ID = NewID()
	r.Findings[0].Preconditions = "source condition fixture"
	r.Quality.EffectScopes[0] = sourceEffectScope(source, r.Findings[0])
	r.Quality.Candidates[0].Original.ID = r.Findings[0].ID
	r.Quality.Candidates[0].PreconditionBinding = &PreconditionBinding{Actor: "HOST_SOURCE_VERIFIER", Policy: StringSequenceVersion, SourceDigest: source.Digest, Text: r.Findings[0].Preconditions, ModelText: "original model fixture"}
	if e = store.Save(r, source); e != nil {
		t.Fatal(e)
	}
	next, e := store.CorrectContent(r.ID, CorrectionRequest{FindingID: r.Findings[0].ID, Field: "preconditions", Text: "local revised condition", Basis: "test editorial change", Actor: "DEVELOPMENT_ASSISTANT", SourceDigest: source.Digest})
	if e != nil || next.Quality.Candidates[0].PreconditionBinding != nil || next.Quality.Semantics != "UNREVIEWED" || next.Gate != "REVIEW_REQUIRED" {
		t.Fatal(e, next)
	}
	old, _, e := store.Load(r.ID)
	if e != nil || old.Quality.Candidates[0].PreconditionBinding == nil || old.Findings[0].Preconditions != "source condition fixture" {
		t.Fatal("immutable parent changed", e)
	}
}
