package audit

import (
	"strings"
	"testing"
)

func TestDiscoveryCheckedSDKWritesBindLocalWriteAndErrorBranch(t *testing.T) {
	const template = `package example
import (
  "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
  "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
)
type Catalog struct{}
func (c *Catalog) save() protogo.Response {
  _, err := sdk.Instance.GetStateByte("items", "record")
  if err != nil { return sdk.Error("read failed") }
  BODY
  return sdk.Success(nil)
}`
	const write = `sdk.Instance.PutStateByte("items", "record", nil)`
	const rejection = `if err != nil { return sdk.Error("write failed") }`
	const checked = "err = " + write + "\n  " + rejection
	for _, test := range []struct {
		name, body, version string
		want                bool
	}{
		{"reassigned method-local result", checked, "v2.3.3", true},
		{"initializer", "if err := " + write + `; err != nil { return sdk.Error("write failed") }`, "v2.3.4", true},
		{"different result", "writeErr := " + write + "\n  " + rejection, "v2.3.4", false},
		{"reassigned before check", "err = " + write + "\n  err = nil\n  " + rejection, "v2.3.4", false},
		{"success return", strings.Replace(checked, `sdk.Error("write failed")`, "sdk.Success(nil)", 1), "v2.3.4", false},
		{"shadowed SDK", "sdk := otherSDK\n  " + checked, "v2.3.4", false},
		{"unverified SDK", checked, "v2.3.99", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, snapshot := testDetectionSnapshot(t, strings.Replace(template, "BODY", test.body, 1), "", test.version)
			input := map[string]interface{}{}
			addDiscoveryWriteChecks(snapshot, input)
			checks, present := input["checked_sdk_writes"].([]discoveryWriteCheck)
			if present != test.want || (input["checked_sdk_write_scope"] == discoveryWriteCheckScope) != test.want {
				t.Fatalf("unexpected write context: %+v", checks)
			}
			if test.want && (len(checks) != 1 || checks[0].Method != "PutStateByte" || checks[0].Write.Quote != write || !strings.Contains(checks[0].Reject.Quote, `return sdk.Error("write failed")`)) {
				t.Fatalf("write and guard were not bound to the same source: %+v", checks)
			}
		})
	}
}
