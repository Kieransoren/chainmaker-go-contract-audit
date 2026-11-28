package audit

import (
	"context"
	"strings"
	"testing"
)

const caller211 = `func commit(raw string)protogo.Response{value:=materialize(raw);if err:=sdk.Instance.PutState("journal","record",value);err!=nil{return sdk.Error(err.Error())};return sdk.Success([]byte(value))}`
const imports211 = `import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"`

func TestV211ClosedFlowsSkipOnlyProvenBenignReview(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		benign       bool
	}{
		{"map overwritten", `package p\n` + imports211 + `)\nvar recent=map[string]string{}\nfunc materialize(raw string)string{recent["record"]=raw;return recent["record"]}\n` + caller211, true},
		{"map history", `package p\n` + imports211 + `)\nvar recent=map[string]string{}\nfunc materialize(raw string)string{previous:=recent["record"];recent["record"]=raw;return previous+"/"+raw}\n` + caller211, false},
		{"environment logging", `package p\n` + imports211 + `;"os";"strings";"log")\nfunc materialize(raw string)string{region:=strings.TrimSpace(os.Getenv("ZONE"));log.Print(region);return raw}\n` + caller211, true},
		{"environment stored", `package p\n` + imports211 + `;"os";"strings")\nfunc materialize(raw string)string{region:=strings.TrimSpace(os.Getenv("ZONE"));return region+raw}\n` + caller211, false},
		{"clock logging", `package p\n` + imports211 + `;"time";"strconv";"log")\nfunc materialize(raw string)string{stamp:=strconv.FormatInt(time.Now().UnixNano(),10);log.Print(stamp);return raw}\n` + caller211, true},
		{"clock stored", `package p\n` + imports211 + `;"time";"strconv")\nfunc materialize(raw string)string{stamp:=strconv.FormatInt(time.Now().UnixNano(),10);return raw+stamp}\n` + caller211, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := strings.ReplaceAll(tc.source, `\n`, "\n")
			dir, _ := qualityFixture(t, source)
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, prompt string, in, out interface{}) (Usage, error) {
				calls++
				if result, ok := out.(*ModelOutput); ok {
					result.Findings = []ModelFinding{}
				} else {
					data := in.(map[string]interface{})
					for _, c := range data["candidates"].([]map[string]interface{}) {
						out.(*ReviewOutput).Decisions = append(out.(*ReviewOutput).Decisions, ReviewDecision{ID: c["candidate_id"].(string), Disposition: "accept", Basis: "保留源候选，未声称测试或部署成功"})
					}
				}
				return Usage{Requests: 1}, nil
			}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: tc.name, Mode: "audit", Model: qualityTestConfig(), DisableReviewRepairForEvaluation: true}, caller)
			if e != nil || len(r.Quality.Candidates) == 0 {
				t.Fatalf("source/candidate fixture invalid: %v", e)
			}
			if tc.benign {
				if calls != 1 || len(r.Findings) != 0 {
					t.Fatalf("closed benign flow not withdrawn before review: calls%d findings%d", calls, len(r.Findings))
				}
				for _, c := range r.Quality.Candidates {
					if c.Disposition != "withdraw" || c.HostDecision == nil || c.HostDecision.SourceDigest != r.SourceDigest || c.Proposal != nil {
						t.Fatal("host/model actors or source binding lost")
					}
				}
			} else {
				if calls < 2 {
					t.Fatal("genuine dataflow candidate lost review")
				}
				for _, c := range r.Quality.Candidates {
					if c.HostDecision != nil {
						t.Fatal("unsafe flow received closed proof")
					}
				}
			}
			if r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Quality.SourceExecuted {
				t.Fatal("flow proof upgraded audit/fix approval")
			}
		})
	}
}
