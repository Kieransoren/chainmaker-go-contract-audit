package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const bootstrapLauncher = `package main
import "example/protocol"
func main() { _ = protocol.Start() }
`

const bootstrapTarget = `package protocol
import (
  cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sandbox"
  "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
  "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
)
type adapter struct{}
type Contract struct{}
func Start() error { return (adapter{}).Start(&Contract{}) }
func (adapter) Start(c sdk.Contract) error { return cm.Start(c) }
func (*Contract) InitContract() protogo.Response { return protogo.Response{} }
func (*Contract) UpgradeContract() protogo.Response { return protogo.Response{} }
func (*Contract) InvokeContract(method string) protogo.Response { return protogo.Response{} }
`

func TestPackageBootstrapRejectsUnboundLaunchersAndAdapters(t *testing.T) {
	sdk := &PackageSDKInterface{Version: "v2.4.0", InterfaceSHA: sdkInterface240SHA}
	check := func(source, target string) *PackageBootstrap {
		main := parsePackageSyntax([]File{{Path: "main.go", Data: []byte(source)}})
		packages := map[string]packageSyntax{"protocol": parsePackageSyntax([]File{{Path: "protocol/start.go", Data: []byte(target)}})}
		bindings, _ := localCallBindings("example", main, packages, sdk)
		return localPackageBootstrap("example", main, packages, sdk, bindings)
	}
	got := check(bootstrapLauncher, bootstrapTarget)
	if got == nil || got.Contract != "Contract" || got.SandboxCall.Quote != "cm.Start(c)" ||
		got.Launcher.Quote != "protocol.Start()" || len(got.ContractRoutes) != 3 {
		t.Fatalf("expected the verified bootstrap, got %+v", got)
	}
	for _, test := range []struct {
		name, source, target string
	}{
		{"multiple_launcher_operations", strings.Replace(bootstrapLauncher, "_ = protocol.Start()", "_ = protocol.Start(); _ = protocol.Start()", 1), bootstrapTarget},
		{"wrong_sandbox_import", bootstrapLauncher, strings.Replace(bootstrapTarget, "chainmaker.org/chainmaker/contract-sdk-go/v2/sandbox", "example/fake", 1)},
		{"changed_forwarded_object", bootstrapLauncher, strings.Replace(bootstrapTarget, "cm.Start(c)", "cm.Start(&Contract{})", 1)},
		{"missing_callback", bootstrapLauncher, strings.Replace(bootstrapTarget, "UpgradeContract()", "UpgradeOther()", 1)},
		{"wrong_callback_param", bootstrapLauncher, strings.Replace(bootstrapTarget, "method string", "method []byte", 1)},
		{"shadowed_param_type", bootstrapLauncher, bootstrapTarget + "\ntype string []byte\n"},
		{"nonempty_constructor", bootstrapLauncher, strings.Replace(bootstrapTarget, "&Contract{}", "&Contract{x: 0}", 1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if proof := check(test.source, test.target); proof != nil {
				t.Fatalf("accepted an unbound startup path: %+v", proof)
			}
		})
	}
}

func TestPackageBootstrapReportBinding(t *testing.T) {
	dir := t.TempDir()
	for name, data := range map[string]string{
		"main.go": bootstrapLauncher, "protocol/start.go": bootstrapTarget,
		"go.mod": "module example\n\ngo 1.18\nrequire " + storeRoleSDK + " v2.4.0\n",
		"go.sum": storeRoleSDK + " v2.4.0 " + sdkModule240Sum + "\n" +
			storeRoleSDK + " v2.4.0/go.mod " + sdkGoMod240Sum + "\n",
	} {
		filename := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Run(context.Background(), Store{Root: t.TempDir()}, Request{
		Path: dir, Project: "bootstrap", Mode: "audit", Model: ModelConfig{Kind: "off"},
	})
	if err != nil || r.Quality == nil || len(r.Quality.Packages) != 2 {
		t.Fatalf("unexpected audit report: %v", err)
	}
	p := &r.Quality.Packages[0]
	original := p.Bootstrap
	if original == nil || len(p.Unresolved) != 1 || r.Quality.Execution != "PARTIAL" {
		t.Fatal("proof did not retain broader package uncertainty")
	}
	for _, e := range []Evidence{original.Launcher, original.Constructor, original.Adapter, original.SandboxCall} {
		if err := ValidateEvidence(s, e); err != nil {
			t.Fatal(err)
		}
	}
	if err := validatePackageAudits(s, r); err != nil {
		t.Fatal(err)
	}
	p.Bootstrap = nil
	if err := validatePackageAudits(s, r); err == nil || err.Error() != "LOCAL_BOOTSTRAP_SOURCE_BINDING_INVALID" {
		t.Fatalf("accepted removed bootstrap evidence: %v", err)
	}
	p.Bootstrap = original
	p.Bootstrap.ContractRoutes[2].Declaration.Quote += " "
	if err := validatePackageAudits(s, r); err == nil || err.Error() != "LOCAL_BOOTSTRAP_SOURCE_BINDING_INVALID" {
		t.Fatalf("accepted changed callback evidence: %v", err)
	}
}
