package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReplayHelperInspectionDoesNotTurnEffectsIntoReadProof(t *testing.T) {
	read := strings.Replace(businessRead, `sdk.Instance.GetState("used",receiptID)`, `readReceipt(receiptID)`, 1)
	for _, tc := range []struct {
		name, helper    string
		calls, discards int
	}{
		{"transparent", `func readReceipt(id string)(string,error){return sdk.Instance.GetState("used",id)}`, 1, 0},
		{"discarded write", `func readReceipt(id string)(string,error){_=sdk.Instance.PutState("hidden","x","y");return sdk.Instance.GetState("used",id)}`, 2, 1},
		{"discarded read", `func readReceipt(id string)(string,error){v,_:=sdk.Instance.GetState("used",id);return v,nil}`, 1, 1},
		{"closure excluded", `func readReceipt(id string)(string,error){_ = func(){_=sdk.Instance.PutState("x","y","z")};return sdk.Instance.GetState("used",id)}`, 1, 0},
		{"SDK shadow excluded", `func readReceipt(id string)(string,error){sdk:=struct{Instance interface{GetState(string,string)(string,error)}}{};return sdk.Instance.GetState("used",id)}`, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := businessFixture(t, read+businessMark+businessWrite)
			if e := os.WriteFile(filepath.Join(dir, "helper.go"), []byte("package p\nimport \"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk\"\n"+tc.helper), 0600); e != nil {
				t.Fatal(e)
			}
			s, e := SnapshotDir(dir)
			if e != nil {
				t.Fatal(e)
			}
			got := inspectReplayHelpers(s)
			if len(got) != 1 || len(got[0].SDKCalls) != tc.calls {
				t.Fatalf("%+v", got)
			}
			n := 0
			for _, call := range got[0].SDKCalls {
				if call.ErrorDiscarded {
					n++
				}
				if ValidateEvidence(s, call.Evidence) != nil {
					t.Fatal("unbound evidence")
				}
			}
			if n != tc.discards || ValidateEvidence(s, got[0].Call) != nil || ValidateEvidence(s, got[0].Helper) != nil {
				t.Fatal(got)
			}
			if tc.name == "discarded write" && (got[0].LeadingWrite == nil || got[0].TailRead == nil || got[0].CallerErrorGuard == nil) {
				t.Fatal("leading write/read error lifecycle missing", got)
			}
			if tc.name == "discarded read" && got[0].TailRead != nil {
				t.Fatal("discarded error claimed as propagated")
			}
			for _, e := range []*Evidence{got[0].TailRead, got[0].CallerErrorGuard, got[0].LeadingWrite} {
				if e != nil && ValidateEvidence(s, *e) != nil {
					t.Fatal("unbound lifecycle evidence")
				}
			}
			checks := checkReplayRequirements(s)
			if tc.name != "transparent" && checks[0].SourceStatus != "UNSUPPORTED_FLOW" {
				t.Fatal("observation became a proof", checks)
			}
		})
	}
}
