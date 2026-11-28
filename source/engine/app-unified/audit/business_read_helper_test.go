package audit

import (
	"strings"
	"testing"
)

func TestTransparentReplayReadProvesOnlyExactReadWrapper(t *testing.T) {
	helper := `func readReceipt(id string)(string,error){return sdk.Instance.GetState("used",id)}`
	read := strings.Replace(businessRead, `sdk.Instance.GetState("used",receiptID)`, `readReceipt(receiptID)`, 1)
	for _, tc := range []struct {
		name, helper string
		want         string
	}{
		{"transparent", helper, "GUARD_AND_MARKER_PRESENT"},
		{"constant key", strings.Replace(helper, `"used",id`, `"used","constant"`, 1), "UNSUPPORTED_FLOW"},
		{"write before read", strings.Replace(helper, `return sdk.Instance`, `_=sdk.Instance.PutState("x","y","z");return sdk.Instance`, 1), "UNSUPPORTED_FLOW"},
		{"drop read error", `func readReceipt(id string)(string,error){v,_:=sdk.Instance.GetState("used",id);return v,nil}`, "UNSUPPORTED_FLOW"},
		{"recursive", `func readReceipt(id string)(string,error){return readReceipt(id)}`, "UNSUPPORTED_FLOW"},
		{"wrong namespace", strings.Replace(helper, `"used",id`, `"other",id`, 1), "DECLARED_GUARD_MISSING"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, s := businessFixture(t, read+businessMark+businessWrite)
			_ = dir
			for i := range s.Manifest.Files {
				if strings.HasSuffix(s.Manifest.Files[i].Path, ".go") {
					s.Manifest.Files[i].Data = append(s.Manifest.Files[i].Data, []byte("\n"+tc.helper)...)
					s.Manifest.Files[i].Size = len(s.Manifest.Files[i].Data)
					s.Manifest.Files[i].SHA256 = Hash(s.Manifest.Files[i].Data)
				}
			}
			s.Digest = Hash(JSON(s.Manifest))
			checks := checkReplayRequirements(s)
			if len(checks) != 1 || checks[0].SourceStatus != tc.want {
				t.Fatalf("%s %+v", tc.name, checks)
			}
			if tc.want == "GUARD_AND_MARKER_PRESENT" {
				if len(checks[0].ResolvedReads) != 1 || ValidateEvidence(s, checks[0].ResolvedReads[0].SDKRead) != nil || ValidateEvidence(s, checks[0].ResolvedReads[0].Call) != nil {
					t.Fatal("missing helper provenance")
				}
			}
		})
	}
}
