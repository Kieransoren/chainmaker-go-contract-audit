package audit

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

func mapFixture219(t *testing.T, files map[string]string) Snapshot {
	t.Helper()
	s := flowSnapshot211(t, files)
	s.sourceFixes217, s.semanticGuards218, s.claimComposition219 = true, true, true
	s.closedFlowAnalysis211 = buildClosedFlows211(s)
	return s
}

func TestV219GlobalDeclarationBoundaryAndObjectCoverage(t *testing.T) {
	base := "package p\n" + imports211 + ")\nvar history=map[string]string{}\nfunc materialize(raw string)string{history[\"record\"]=raw;return history[\"record\"]}\n" + caller211
	for _, tc := range []struct {
		name, source, quote string
		want                bool
	}{
		{"plain", base, "var history=map[string]string{}", true},
		{"delete then overwrite", strings.Replace(base, `history["record"]=raw`, `delete(history,"record");history["record"]=raw`, 1), "var history=map[string]string{}", true},
		{"renamed", strings.ReplaceAll(base, "history", "memo"), "var memo=map[string]string{}", true},
		{"single grouped spec", strings.Replace(base, "var history=map[string]string{}", "var (history=map[string]string{})", 1), "var (history=map[string]string{})", true},
		{"multiple grouped specs", strings.Replace(base, "var history=map[string]string{}", "var (history=map[string]string{};other=1)", 1), "var (history=map[string]string{};other=1)", false},
		{"wrong declaration", base + "\nvar other=map[string]string{}", "var other=map[string]string{}", false},
		{"comment only", strings.Replace(base, "var history", "// history declaration\nvar history", 1), "// history declaration", false},
		{"exported", strings.ReplaceAll(base, "history", "History"), "var History=map[string]string{}", false},
		{"escaped map", base + "\nvar alias=history", "var history=map[string]string{}", false},
		{"extra historical use", base + "\nfunc old()string{return history[\"record\"]}", "var history=map[string]string{}", false},
		{"previous read", strings.Replace(base, `history["record"]=raw;return history["record"]`, `previous:=history["record"];history["record"]=raw;return previous+raw`, 1), "var history=map[string]string{}", false},
		{"map shadow", strings.Replace(base, `history["record"]=raw`, `history:=map[string]string{};history["record"]=raw`, 1), "var history=map[string]string{}", false},
		{"builtin shadow", base + "\ntype string int", "var history=map[string]string{}", false},
		{"delete shadow", strings.Replace(base, `history["record"]=raw`, `delete(history,"record");history["record"]=raw`, 1) + "\nfunc delete(map[string]string,string){}", "var history=map[string]string{}", false},
		{"unhandled SDK error", strings.Replace(base, `if err:=sdk.Instance.PutState("journal","record",value);err!=nil{return sdk.Error(err.Error())}`, `_=sdk.Instance.PutState("journal","record",value)`, 1), "var history=map[string]string{}", false},
		{"opposite SDK guard", strings.Replace(base, "err!=nil", "err==nil", 1), "var history=map[string]string{}", false},
		{"goroutine", base + "\nfunc async(){go func(){}()}", "var history=map[string]string{}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := mapFixture219(t, map[string]string{"main.go": tc.source})
			f := flowFinding211(t, s, "main.go", tc.quote, "CM-G03")
			w := closedFlowFor211(s, f)
			if (w != nil) != tc.want {
				t.Fatalf("boundary witness want%v got%+v", tc.want, w)
			}
			if w == nil {
				return
			}
			b := w.GlobalBinding219
			if b == nil || b.Policy != ClaimCompositionPolicy219 || b.SourceDigest != s.Digest || b.BusinessPolicyDigest != Hash(JSON(s.Policy)) || b.BaseFlowID == w.ID || !strings.Contains(b.Scope, "Sequential") {
				t.Fatal("missing finite binding", w)
			}
			for _, e := range []Evidence{b.Declaration, b.Identifier} {
				if ValidateEvidence(s, e) != nil {
					t.Fatal("unbound evidence")
				}
			}
			copy := *w
			copy.ID = ""
			if w.ID != "vf_"+Hash(JSON(copy))[:32] {
				t.Fatal("binding not in flow ID")
			}
			s.claimComposition219 = false
			if closedFlowFor211(s, f) != nil {
				t.Fatal("new declaration boundary leaked into218")
			}
		})
	}
}

func TestV219CrossFileBindingOwnershipAndTamper(t *testing.T) {
	s := mapFixture219(t, map[string]string{"state.go": "package p\nvar history=map[string]string{}", "helper.go": `package p
func materialize(raw string)string{history["record"]=raw;return history["record"]}`, "caller.go": "package p\n" + imports211 + ")\n" + caller211})
	f := flowFinding211(t, s, "state.go", "var history=map[string]string{}", "CM-G03")
	if closedFlowFor211(s, f) == nil {
		t.Fatal("cross-file object not bound")
	}
	before := string(JSON(s.closedFlowAnalysis211))
	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				w := closedFlowFor211(s, f)
				if w == nil {
					t.Error("witness lost")
					return
				}
				w.References[0].Quote = "poison"
				w.GlobalBinding219.Declaration.Quote = "poison"
			}
		}()
	}
	wg.Wait()
	if string(JSON(s.closedFlowAnalysis211)) != before {
		t.Fatal("cached source mutated")
	}
	if w := closedFlowFor211(s, f); w == nil || w.GlobalBinding219.Declaration.Quote == "poison" {
		t.Fatal("mutable result reused")
	}
	for _, kind := range []string{"data", "manifest", "policy", "witness", "legacy-index", "rehashed-witness"} {
		t.Run(kind, func(t *testing.T) {
			copy := s
			copy.Manifest = s.Manifest
			copy.Manifest.Files = append([]File(nil), s.Manifest.Files...)
			for i := range copy.Manifest.Files {
				copy.Manifest.Files[i].Data = append([]byte(nil), s.Manifest.Files[i].Data...)
			}
			if closedFlowFor211(copy, f) == nil {
				t.Fatal("COPY_LOST_VALID_SOURCE_BEFORE_ANY_MUTATION")
			}
			switch kind {
			case "data":
				copy.Manifest.Files[0].Data = append(copy.Manifest.Files[0].Data, '\n')
			case "manifest":
				copy.Manifest.Files[0].SHA256 = "changed"
			case "policy":
				copy.Policy.Numeric = map[string]Range{"n": {Min: 1, Max: 9}}
			case "witness":
				var a ClosedFlowAnalysis211
				json.Unmarshal(JSON(s.closedFlowAnalysis211), &a)
				a.index = s.closedFlowAnalysis211.index
				a.Witnesses[0].Key = "wrong"
				copy.closedFlowAnalysis211 = &a
			case "rehashed-witness":
				var a ClosedFlowAnalysis211
				if json.Unmarshal(JSON(s.closedFlowAnalysis211), &a) != nil {
					t.Fatal("analysis copy")
				}
				a.index = s.closedFlowAnalysis211.index
				a.Witnesses[0].Key = "wrong"
				a.Witnesses[0].ID = ""
				a.Witnesses[0].ID = "vf_" + Hash(JSON(a.Witnesses[0]))[:32]
				copy.closedFlowAnalysis211 = &a
			case "legacy-index":
				a := *s.closedFlowAnalysis211
				idx := *a.index
				idx.strictBindings = false
				a.index = &idx
				copy.closedFlowAnalysis211 = &a
			}
			if closedFlowFor211(copy, f) != nil {
				t.Fatal("tampered context accepted")
			}
		})
	}
}

func TestV219HistoryCriticismAndAssertionScope(t *testing.T) {
	criticism := `原 preconditions 把历史值描述为“历史前缀”，与源码实际拼接顺序不符：源码是 input 在前、previous 在后，历史值位于后缀。`
	for _, tc := range []struct {
		name, text string
		bad        bool
	}{
		{"recorded critique", criticism, false},
		{"corner quote", strings.NewReplacer("“", "「", "”", "」").Replace(criticism), false},
		{"denied criticism", strings.Replace(criticism, "，与源码", "，并非与源码", 1), true},
		{"not criticism", strings.Replace(criticism, "，与源码", "，不是与源码", 1), true},
		{"later assertion", criticism + "返回值含历史前缀。", true},
		{"ordinary assertion", "返回值含历史前缀。", true},
		{"hypothetical inputs", "假设历史非空，返回值含历史前缀。", true},
		{"log data", "日志字符串为“历史前缀”。", false},
		{"proposed repair", "修复后可改为历史前缀。", false},
		{"wrong quote boundary", `原“历史前缀”描述；返回值含历史前缀，与源码实际拼接顺序不符。`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := semanticFixture218(t, historySource218, `previous:=history["v"]`, "CM-G03")
			s.claimComposition219 = true
			f.Preconditions = "历史后缀。"
			w := semanticGuardWitnesses218(s, f, tc.text)
			if hasGuard218(w, "SOURCE_HISTORY_COMPONENT_POSITION_MISMATCH") != tc.bad {
				t.Fatalf("scope want%v got%+v", tc.bad, w)
			}
		})
	}
	s, f := semanticFixture218(t, historySource218, `previous:=history["v"]`, "CM-G03")
	f.Reason = criticism
	if !hasGuard218(semanticGuardWitnesses218(s, f, ""), "SOURCE_HISTORY_COMPONENT_POSITION_MISMATCH") {
		t.Fatal("legacy218 changed")
	}
	s, f = semanticFixture218(t, strings.Replace(historySource218, `raw+"|"+previous`, `previous+"|"+raw`, 1), `previous:=history["v"]`, "CM-G03")
	s.claimComposition219 = true
	f.Reason = "返回值含历史后缀。"
	if !hasGuard218(semanticGuardWitnesses218(s, f, ""), "SOURCE_HISTORY_COMPONENT_POSITION_MISMATCH") {
		t.Fatal("actual prefix source not checked")
	}
}

func TestV219FieldDeltaDecisionsNotImplicitMerges(t *testing.T) {
	s, f := semanticFixture218(t, historySource218, `previous:=history["v"]`, "CM-G03")
	s.claimComposition219 = true
	f.Reason, f.Preconditions, f.Suggestion = "原解释。", "历史后缀。", "原建议。"
	reason, condition, advice := "源码指定的新解释。", "历史前缀。", "源码指定的新建议。"
	c := CandidateRecord{ID: "candidate-0001", Draft: f, Proposal: &ReviewDecision{Disposition: "revise", Patch: &ReviewPatch{Reason: &reason, Preconditions: &condition, Suggestion: &advice}}}
	p := buildRepairFieldPlan(s, c)
	if strings.Join(p.RequiredPatchFields, ",") != "reason,preconditions,suggestion" || len(p.PriorFieldRestatements219) != 3 {
		t.Fatal("mixed field decision not explicit", p)
	}
	for _, v := range p.PriorFieldRestatements219 {
		if v.SourceDigest != s.Digest || v.BusinessPolicyDigest != Hash(JSON(s.Policy)) || v.CandidateID != c.ID || len(v.OriginalSHA) != 64 || len(v.PreviousSHA) != 64 || !strings.Contains(v.Scope, "not semantic approval") {
			t.Fatal("delta binding", v)
		}
	}
	if strings.Contains(string(JSON(p.PriorFieldRestatements219)), reason) || strings.Contains(string(JSON(p.PriorFieldRestatements219)), advice) {
		t.Fatal("prior text duplicated instead of hashed")
	}
	if repairPatchHasRequiredFields(ReviewDecision{Disposition: "revise", Patch: &ReviewPatch{Preconditions: &f.Preconditions}}, p) {
		t.Fatal("silent field loss allowed")
	}
	// Reversion is an explicit decision and is revalidated against the ORIGINAL.
	revert := ReviewDecision{Disposition: "revise", Patch: &ReviewPatch{Reason: &f.Reason, Preconditions: &f.Preconditions, Suggestion: &f.Suggestion}}
	if !repairPatchHasRequiredFields(revert, p) || len(repairFieldFailures(s, patchFinding(f, revert.Patch), "")) != 0 {
		t.Fatal("explicit valid ORIGINAL reversion refused")
	}
	// An isolated harmful patch can still be omitted when the ORIGINAL is valid.
	c.Proposal.Patch = &ReviewPatch{Preconditions: &condition}
	p = buildRepairFieldPlan(s, c)
	if len(p.Failures) == 0 || len(p.RequiredPatchFields) != 0 || len(p.PriorFieldRestatements219) != 0 {
		t.Fatal("harmful prior delta forced", p)
	}
	if !repairPatchHasRequiredFields(ReviewDecision{Disposition: "accept"}, p) {
		t.Fatal("drop isolated harmful patch refused")
	}
	for _, kind := range []string{"same-value", "no-proposal", "accept", "no-failure", "legacy", "tamper"} {
		t.Run(kind, func(t *testing.T) {
			copy := s
			previous := *c.Proposal
			previous.Patch = &ReviewPatch{Reason: &reason, Preconditions: &condition}
			candidate := c
			candidate.Proposal = &previous
			switch kind {
			case "same-value":
				previous.Patch.Reason = &f.Reason
			case "no-proposal":
				candidate.Proposal = nil
			case "accept":
				previous.Disposition = "accept"
			case "no-failure":
				previous.Patch.Preconditions = &f.Preconditions
			case "legacy":
				copy.claimComposition219 = false
			case "tamper":
				copy.Digest = "changed"
			}
			plan := buildRepairFieldPlan(copy, candidate)
			if len(plan.PriorFieldRestatements219) != 0 {
				t.Fatal("unbound or unnecessary delta plan")
			}
		})
	}
	if repairFieldContract219(Snapshot{}) != repairFieldContract || repairFieldContract219(s) == repairFieldContract {
		t.Fatal("legacy prompt bytes/new prompt decision")
	}
}
