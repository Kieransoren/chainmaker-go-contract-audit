package audit

import (
	"reflect"
	"strings"
	"testing"
)

func TestV189EventsBindRHSReadBeforeGlobalWriteAndActualSuccessPath(t *testing.T) {
	caller := `var history string;func record(raw string)protogo.Response{history=history+raw;value:=history;return persist(value)}`
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, caller, responseHelper185, nil)
	traces := SourceResponseEvents(s)
	if len(traces) != 1 {
		t.Fatal(traces)
	}
	trace := traces[0]
	kinds := []string{}
	for i, e := range trace.Events {
		if e.Ordinal != i+1 || ValidateEvidence(s, e.Evidence) != nil {
			t.Fatal(e)
		}
		kinds = append(kinds, e.Kind)
	}
	want := []string{"GLOBAL_READ", "GLOBAL_ASSIGN", "GLOBAL_READ", "LOCAL_ASSIGN", "CALL_RESPONSE_HELPER", "SDK_WRITE_ATTEMPT", "SUCCESS_RESPONSE"}
	if !reflect.DeepEqual(kinds, want) || trace.Events[0].Evidence.Start <= trace.Events[1].Evidence.Start {
		t.Fatal("evaluation order confused with lexical LHS position", trace)
	}
	if trace.Events[len(trace.Events)-1].Condition != "SDK_WRITE_SUCCEEDS" {
		t.Fatal(trace)
	}
	original := string(JSON(traces))
	compact := responseEventInput189(traces)
	if string(JSON(traces)) != original || compact[0].Events[0].Evidence.Quote != "" || trace.SourceDigest != s.Digest || !strings.HasPrefix(trace.ID, "se_") {
		t.Fatal("compaction changed retained facts", traces)
	}
	if string(JSON(SourceResponseEvents(s))) != original {
		t.Fatal("unstable trace")
	}
	helper := `func persist(value string)protogo.Response{_ = cm.Instance.PutState("receipts","item",value);return cm.Success([]byte(value))}`
	s2 := returnFixture187(t, echoDeclaration187, canonicalRouter187, caller, helper, nil)
	changed := SourceResponseEvents(s2)
	if len(changed) != 1 || changed[0].ID == trace.ID || changed[0].Events[len(changed[0].Events)-1].Condition != "ANY_SDK_WRITE_RESULT" {
		t.Fatal("discarded errors given checked-success path", changed)
	}
}

func TestV189ShadowsAmbiguityAndUnsupportedPathsDoNotCreateOrderProofs(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, `var history string;func record(raw string)protogo.Response{history:=raw;value:=history;return persist(value)}`, responseHelper185, nil)
	for _, trace := range SourceResponseEvents(s) {
		for _, e := range trace.Events {
			if e.Kind == "GLOBAL_READ" || e.Kind == "GLOBAL_ASSIGN" {
				t.Fatal("local shadow bound as package memory", e)
			}
		}
	}
	s = returnFixture187(t, echoDeclaration187, canonicalRouter187, `var history string;func record(raw string)protogo.Response{value:=history;history=raw;value=raw;return persist(value)}`, responseHelper185, nil)
	traces := SourceResponseEvents(s)
	if len(traces) != 1 {
		t.Fatal("supported source trace lost", traces)
	}
	if eventOrderContradicted189(traces[0], "先构造value，再执行history=raw。") {
		t.Fatal("ambiguous value mention assigned an invented definition")
	}
	s = returnFixture187(t, echoDeclaration187, canonicalRouter187, `var history string;func record(raw string)protogo.Response{if raw!="" {history=raw};return persist(raw)}`, responseHelper185, nil)
	if got := SourceResponseEvents(s); len(got) > 0 {
		t.Fatal("conditional source given straight-line trace", got)
	}
	s = returnFixture187(t, echoDeclaration187, canonicalRouter187, `var history string;func record(raw string)protogo.Response{`+strings.Repeat("history=raw;", 70)+`return persist(raw)}`, responseHelper185, nil)
	if got := SourceResponseEvents(s); len(got) > 0 {
		t.Fatal("event budget silently truncated into proof", len(got[0].Events))
	}
}

func TestV189NegationIsLocalAndDoesNotExcuseDoubleOrLaterAssertions(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, responseHelper185, nil)
	trace := SourceResponseEvents(s)[0]
	for _, text := range []string{
		"不是不能说先构造value，再执行history=raw。",
		"不能说先构造value，再执行history=raw；但先构造value，再执行history=raw。",
		"若先构造value，再执行history=raw，会改变源码；实际先构造value，再执行history=raw。",
	} {
		if !eventOrderContradicted189(trace, text) {
			t.Errorf("positive assertion hidden: %s", text)
		}
	}
	// A list/cooccurrence is not a temporal proposition.
	if eventOrderContradicted189(trace, "构造value和history=raw都出现在record中。") {
		t.Fatal("cooccurrence interpreted as order")
	}
	if regexpMatches := goTextPattern189(`value := "a b" + raw`); strings.Contains(regexpMatches, `"ab"`) {
		t.Fatal("literal changed")
	}
}

func TestV189WithdrawalBasisAndPrivateLegacyPath(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, `var history string;func record(raw string)protogo.Response{history=raw;value:=history;return persist(value)}`, responseHelper185, nil)
	flow := SourceResponsePayloadFlows(s)[0]
	f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition}
	d := ReviewDecision{ID: "one", Disposition: "withdraw", Basis: "包级history未在调用之间保留或影响业务数据。"}
	out, err := applyReview(s, []CandidateRecord{{ID: "one", Original: f, Draft: f}}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if err != nil || len(out) != 1 || out[0].Disposition != "unresolved" || !strings.Contains(strings.Join(out[0].Checks, ","), "SOURCE_GLOBAL_MEMORY_LIFETIME_UNVERIFIED") {
		t.Fatal("withdrawal bypassed basis check", out, err)
	}
	s.legacyExplanation189 = true
	if len(SourceResponseEvents(s)) > 0 || sourceEventPrompt189(s, "original") != "original" || len(responseExplanationFieldFailures189(s, f, d.Basis)) > 0 {
		t.Fatal("private188 replay changed")
	}
	s = returnFixture187(t, "record durably stores this transaction's value in receipts/item.", canonicalRouter187, responseCaller185, responseHelper185, nil)
	s.legacyExplanation189 = true
	s.decisionProofs = buildDecisionProofs(s)
	if got := SourceReturnChecks(s); len(got) != 1 || got[0].SourceStatus != "UNKNOWN_DECLARATION" {
		t.Fatal("historical mandatory topic rewritten", got)
	}
}
