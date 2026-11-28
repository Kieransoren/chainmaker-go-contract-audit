package audit

import "testing"

func TestPackageLedgerScopePreservesStateAndUnknownCalls(t *testing.T) {
	const module = "example.org/case"
	const sdk = "chainmaker.org/chainmaker/contract-sdk-go/v2"
	const source = `package main
import (
  "fmt"
  "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
  pb "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
)
type App struct{}
func (a *App) helper() { sdk.Instance.EmitEvent("event", nil) }
func (a *App) InvokeContract(method string) pb.Response {
  a.helper()
  arg := sdk.Instance.GetArgs()
  if len(arg) == 0 { err := fmt.Errorf("empty"); return sdk.Error(err.Error()) }
  return sdk.Success([]byte("ok"))
}
`
	for _, tt := range []struct {
		name, extra, sum string
		pending          []string
		proven           bool
	}{
		{"events-and-responses", "", ledgerScopeSDKSum, nil, true},
		{"ledger-update", `func write() { _ = sdk.Instance.PutState("k", "f", "v") }`, ledgerScopeSDKSum, nil, false},
		{"ledger-read", `func read() { _, _ = sdk.Instance.GetState("k", "f") }`, ledgerScopeSDKSum, nil, false},
		{"external-dispatch", `func invoke(f func()) { f() }`, ledgerScopeSDKSum, nil, false},
		{"dynamic-error", `func describe(e error) string { err := e; return err.Error() }`, ledgerScopeSDKSum, nil, false},
		{"formatter-callback", `func describe(v interface{}) error { return fmt.Errorf("%v", v) }`, ledgerScopeSDKSum, nil, false},
		{"sdk-value-escape", `var get = sdk.Instance.GetArgs`, ledgerScopeSDKSum, nil, false},
		{"pending-local-import", "", ledgerScopeSDKSum, []string{"adapter"}, false},
		{"sdk-pin-mismatch", "", "h1:different", nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			main := File{Path: "main.go", Data: []byte(source + tt.extra)}
			s := Snapshot{Digest: "pinned", Manifest: Manifest{Files: []File{main,
				{Path: "go.mod", Data: []byte("module " + module + "\nrequire " + sdk + " v2.3.4\n")},
				{Path: "go.sum", Data: []byte(sdk + " v2.3.4 " + tt.sum + "\n" + sdk + " v2.3.4/go.mod " + ledgerScopeSDKModSum)},
			}}}
			got := packageLedgerScope(s, parsePackageSyntax([]File{main}), module, tt.pending)
			if (got != nil) != tt.proven {
				t.Fatalf("unexpected package proof: %#v", got)
			}
			if got != nil && (len(got.SDKMethods) != 4 || got.SourceDigest != s.Digest) {
				t.Fatalf("unexpected method coverage: %#v", got)
			}
		})
	}
}
