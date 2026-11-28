package audit

import (
	"strings"
	"testing"
)

func TestReplayMutationCannotReuseStaleGuardOrMarker(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"read marker cleared before guard", strings.Replace(businessRead, `if used!=""`, `used="";if used!=""`, 1) + businessMark + businessWrite},
		{"marker cleared after valid marking", businessRead + businessMark + strings.Replace(businessMark, `receiptID,"1"`, `receiptID,""`, 1) + businessWrite},
		{"marker overwritten twice", businessRead + businessMark + businessMark + businessWrite},
		{"marker read replaced with another key", strings.Replace(businessRead, `if used!=""`, `used,e=sdk.Instance.GetState("other",receiptID);if e!=nil{return sdk.Error(e.Error())};if used!=""`, 1) + businessMark + businessWrite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, s := businessFixture(t, tc.body)
			v := checkReplayRequirements(s)
			if len(v) != 1 || v[0].SourceStatus != "UNSUPPORTED_FLOW" {
				t.Fatalf("mutated flow must be unknown, not proved: %+v", v)
			}
		})
	}
}
