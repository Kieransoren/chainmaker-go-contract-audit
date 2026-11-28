package audit

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const callbackCoreR02 = `func Core(body string,lookup func()(string,bool))string{return "fixed/"+body}`
const callbackArgR02 = `func()(string,bool){return os.LookupEnv("ZONE")}`
const callbackCallR02 = `func submit()protogo.Response{return publish(Core("body",` + callbackArgR02 + `))}`
const callbackPublishR02 = `func publish(v string)protogo.Response{if err:=sdk.Instance.PutState("receipt","latest",v);err!=nil{return sdk.Error(err.Error())};return sdk.Success([]byte(v))}`
const callbackImportsR02 = `package p
import("os";"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
`

func TestDeliveryR02UnusedCallbackBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, core, caller string
		withdrawn          bool
	}{
		{"unused", callbackCoreR02, callbackCallR02, true},
		{"invoked", `func Core(body string,lookup func()(string,bool))string{v,_:=lookup();return v+body}`, callbackCallR02, false},
		{"forwarded", `func use(lookup func()(string,bool))string{v,_:=lookup();return v};func Core(body string,lookup func()(string,bool))string{return use(lookup)+body}`, callbackCallR02, false},
		{"escaped", `var saved func()(string,bool);func Core(body string,lookup func()(string,bool))string{saved=lookup;return body}`, callbackCallR02, false},
		{"captured", `func Core(body string,lookup func()(string,bool))string{read:=func()string{v,_:=lookup();return v};return read()+body}`, callbackCallR02, false},
		{"local target shadow", callbackCoreR02, `func submit()protogo.Response{Core:=func(body string,lookup func()(string,bool))string{v,_:=lookup();return v+body};return publish(Core("body",` + callbackArgR02 + `))}`, false},
		{"function alias", callbackCoreR02, `func submit()protogo.Response{fn:=Core;return publish(fn("body",` + callbackArgR02 + `))}`, false},
		{"duplicate declaration", callbackCoreR02 + `;` + callbackCoreR02, callbackCallR02, false},
		{"immediately invoked", `func Core(body, zone string)string{return body}`, `func submit()protogo.Response{return publish(Core("body",func()string{v,_:=os.LookupEnv("ZONE");return v}()))}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := qualityFixture(t, callbackImportsR02+tc.core+"\n"+tc.caller+"\n"+callbackPublishR02)
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, prompt string, in, out interface{}) (Usage, error) {
				calls++
				if prompt == discoveryContract {
					out.(*ModelOutput).Findings = []ModelFinding{}
				} else {
					for _, c := range in.(map[string]interface{})["candidates"].([]map[string]interface{}) {
						out.(*ReviewOutput).Decisions = append(out.(*ReviewOutput).Decisions, ReviewDecision{ID: c["candidate_id"].(string), Disposition: "accept", Basis: "保留候选；没有执行目标或证明 SDK 效果"})
					}
				}
				return Usage{Requests: 1}, nil
			}
			r, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: tc.name, Mode: "audit", Model: qualityTestConfig(), DisableReviewRepairForEvaluation: true}, caller)
			if err != nil || len(r.Quality.Candidates) == 0 {
				t.Fatalf("fixture err=%v", err)
			}
			if tc.withdrawn {
				if calls != 1 || len(r.Findings) != 0 {
					t.Fatalf("uninvoked callback still sent to review: calls=%d findings=%d", calls, len(r.Findings))
				}
				for _, c := range r.Quality.Candidates {
					if c.Disposition != "withdraw" || c.HostDecision == nil || c.ClosedFlow211 == nil || c.ClosedFlow211.Kind != "uninvoked_callback_environment" || c.Proposal != nil {
						t.Fatal("source proof or actor lost", JSON(c))
					}
				}
			} else {
				if calls < 2 {
					t.Fatal("unsupported/used callback incorrectly bypassed review")
				}
				for _, c := range r.Quality.Candidates {
					if c.HostDecision != nil {
						t.Fatal("unsafe or unknown case received withdrawal", JSON(c))
					}
				}
			}
			if r.Quality.SourceExecuted || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Gate != "REVIEW_REQUIRED" {
				t.Fatal("approval scope changed")
			}
		})
	}
}

// Captured responses are replayed locally; no HTTP caller is installed here.
func TestDeliveryR02Recorded16(t *testing.T) {
	path := os.Getenv("AUDIT_DELIVERY_R02_FIXTURE")
	if path == "" {
		t.Skip("archived replay requires AUDIT_DELIVERY_R02_FIXTURE")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rows []capturedRejectedList223
	if err = json.Unmarshal(raw, &rows); err != nil || len(rows) != 16 {
		t.Fatal("fixture", err)
	}
	results := []map[string]interface{}{}
	for _, row := range rows {
		t.Run(row.CaseID, func(t *testing.T) {
			dir, _ := materializeRejectedSource223(t, row)
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, prompt string, _ interface{}, out interface{}) (Usage, error) {
				calls++
				var value interface{} = row.Review
				if prompt == discoveryContract {
					value = row.Discovery
				}
				if calls > 2 {
					t.Fatal("unexpected extra callback")
				}
				return Usage{Requests: 1}, json.Unmarshal(JSON(value), out)
			}
			r, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: row.CaseID, Mode: "audit", Model: qualityTestConfig(), LegacyReplayHelpersForEvaluation: true, LegacyFunctionContractsForEvaluation: true}, caller)
			if err != nil {
				t.Fatal(err)
			}
			if r.SourceDigest != row.SourceDigest || r.Quality.SourceExecuted || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" {
				t.Fatal("binding/approval drift")
			}
			cats := []string{}
			for _, f := range r.Findings {
				cats = append(cats, f.Category)
			}
			results = append(results, map[string]interface{}{"case_id": row.CaseID, "scripted_callbacks": calls, "execution": r.Quality.Execution, "categories": cats, "report": r})
		})
	}
	if path := os.Getenv("AUDIT_DELIVERY_R02_REPLAY"); path != "" {
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		if e = json.NewEncoder(f).Encode(map[string]interface{}{"scope": "16 frozen captured responses, not fresh inference or generalization accuracy", "new_provider_requests": 0, "results": results}); e != nil {
			t.Fatal(e)
		}
	}
}

func TestDeliveryR02SourcePinsAndEvidenceRemainRequired(t *testing.T) {
	_, s := qualityFixture(t, callbackImportsR02+callbackCoreR02+"\n"+callbackCallR02+"\n"+callbackPublishR02)
	s.closedFlows211 = true
	s.sourceFixes217 = true
	s.claimComposition219 = true
	fs := Scan(s).Findings
	if len(fs) != 1 {
		t.Fatal("source candidate", len(fs))
	}
	f := fs[0]
	if w := closedFlowFor211(s, f); w == nil {
		t.Fatal("expected bounded witness")
	}
	f.Evidence.Quote += " altered"
	if closedFlowFor211(s, f) != nil {
		t.Fatal("invalid quote accepted")
	}
	f = fs[0]
	f.Evidence.Start = 0
	f.Evidence.End = len(s.Manifest.Files[0].Data)
	f.Evidence.Quote = string(s.Manifest.Files[0].Data)
	f.Evidence.StartLine = 1
	f.Evidence.EndLine = strings.Count(f.Evidence.Quote, "\n") + 1
	if closedFlowFor211(s, f) != nil {
		t.Fatal("whole-source evidence must not borrow literal proof")
	}
	f = fs[0]
	s.Manifest.Files[0].Data = append(s.Manifest.Files[0].Data, byte(' '))
	if closedFlowFor211(s, f) != nil {
		t.Fatal("stale source hash accepted")
	}
}
