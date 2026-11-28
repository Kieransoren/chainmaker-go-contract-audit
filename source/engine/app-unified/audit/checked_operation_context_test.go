package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPinnedCheckedOperationContext(t *testing.T) {
	const fixture = `package inventory
import (
	"fmt"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
	"chainmaker.org/chainmaker/common/v2/crypto"
	"chainmaker.org/chainmaker/contract-utils/safemath"
)
func total(old *safemath.SafeUint256) error {
	state, err := sdk.NewStoreMap("totals", 1, crypto.HASH_TYPE_SHA256)
	if err != nil { return fmt.Errorf("state: %v",err) }
	amount, ok := safemath.SafeAdd(old,safemath.SafeUintOne)
	if !ok { return fmt.Errorf("addition") }
	return state.Set([]string{"current"}, []byte(amount.ToString()))
}
`
	for _, tc := range []struct {
		name, from, to string
		wantCount      int
	}{
		{"both", "", "", 2},
		{"numeric-success-branch", "if !ok", "if ok", 1},
		{"numeric-logging", `return fmt.Errorf("addition")`, `fmt.Printf("addition")`, 1},
		{"constructor-success-branch", "err != nil", "err == nil", 1},
		{"unbound-pkg", "contract-utils/safemath", "other/safemath", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := strings.Replace(fixture, tc.from, tc.to, 1)
			dir, _ := storeRoleFixtureSource(t, source, storeRoleFixturePolicy, true)
			files := map[string]string{
				"go.mod": "module inventory\ngo 1.18\nrequire (\n" + storeRoleSDK + " v2.3.2\n" + storeRoleUtilities + " " + storeRoleUtilityVersion + "\n)\n",
				"go.sum": storeRoleSDK + " v2.3.2 " + storeRoleSDKSum + "\n" + storeRoleUtilities + " " + storeRoleUtilityVersion + " " + storeRoleUtilitySum + "\n",
			}
			for name, data := range files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			s, err := SnapshotDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			rows := checkedOperations(s)
			if len(rows) != tc.wantCount {
				t.Fatalf("expected %d checks, got %+v", tc.wantCount, rows)
			}
			if tc.name != "both" {
				return
			}
			if rows[0].Operation != "safemath.SafeAdd" || rows[1].Local != "state" || rows[0].ReturnLine <= rows[0].StartLine {
				t.Fatal(rows)
			}
			input := map[string]interface{}{"source": "frozen bytes"}
			prompt, packet := addCheckedOperationContext(s, ScanResult{}, "audit", input, 48000)
			if !strings.Contains(prompt, "source_operation_checks") || packet["source_operation_checks"] == nil || len(input) != 1 {
				t.Fatal("checked source context not bound safely")
			}
			prompt, packet = addCheckedOperationContext(s, ScanResult{}, "audit", input, 1)
			if prompt != "audit" || len(packet) != 1 {
				t.Fatal("context budget exceeded")
			}
		})
	}
}
