package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkspaceDoesNotInheritTheModuleSDKPin(t *testing.T) {
	const policy = `{"protected_methods":{"refresh":"requireWriter"}}`
	source := strings.Split(detectionFixture, "func requireWriter()")[0]
	source = strings.Replace(source, "PLACE_GUARD",
		`if err := requireWriter(); err != nil { return sdk.Error("restricted") }`, 1)
	dir, _ := testDetectionSnapshot(t, source+senderAttributeGuardFixture, policy, "v2.3.10")
	write := func(name, contents string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.sum", storeRoleSDK+" v2.3.10 "+sdkModule2310Sum+"\n"+
		storeRoleSDK+" v2.3.10/go.mod "+sdkGoMod2310Sum+"\n")
	before, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if profile := packageSDKInterface(before); profile == nil {
		t.Fatal("the input without a workspace should prove the SDK pin")
	}
	if got := len(Scan(before).SecurityPaths); got != 2 {
		t.Fatalf("expected authority and order evidence in the no-workspace control, got %d", got)
	}
	write("go.work", "go 1.18\nuse .\nreplace "+storeRoleSDK+" => ./sdk-mirror\n")
	after, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if before.Digest == after.Digest || !hasGoWorkspace(after.Manifest.Files) {
		t.Fatal("the workspace must be included in the source manifest")
	}
	if ref := detectionSDKForSnapshot(after); ref.Status != "SDK_WORKSPACE_NOT_VERIFIED" || ref.InterfaceSHA != "" || len(ref.Methods) != 0 {
		t.Fatalf("unexpected workspace SDK premise: %+v", ref)
	}
	if packageSDKInterface(after) != nil || len(Scan(after).SecurityPaths) != 0 {
		t.Fatal("the workspace acquired an SDK authority or reentry proof using the root pin")
	}
	if moduleName(after.Manifest.Files) != "" {
		t.Fatal("the workspace unexpectedly bound a single local module graph")
	}
	packages := packageViews(after)
	if len(packages) != 1 || !hasGoWorkspace(packages[0].view.Manifest.Files) || packages[0].view.localSDKInterface != nil {
		t.Fatal("the package view dropped the workspace or minted an SDK interface")
	}

	t.Run("workspace with a nested module", func(t *testing.T) {
		if err := os.Mkdir(filepath.Join(dir, "sdk-mirror"), 0700); err != nil {
			t.Fatal(err)
		}
		write("sdk-mirror/go.mod", "module "+storeRoleSDK+"\n")
		snapshot, err := SnapshotDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if ref := detectionSDKForSnapshot(snapshot); ref.Status != "SDK_MULTIPLE_MODULES_NOT_VERIFIED" {
			t.Fatalf("workspace must preserve the nested-module boundary: %+v", ref)
		}
	})
}
