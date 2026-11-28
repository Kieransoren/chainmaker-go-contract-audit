package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const checksums236 = storeRoleSDK + " v2.3.6 " + sdkModule236Sum + "\n" +
	storeRoleSDK + " v2.3.6/go.mod " + sdkGoMod236Sum + "\n"

func TestSDK236InterfaceRequiresBothPublishedChecksums(t *testing.T) {
	for _, tc := range []struct {
		name, sums, moduleExtra, workspace string
		want                               bool
	}{
		{"exact", checksums236, "", "", true},
		{"wrong module sum", strings.Replace(checksums236, sdkModule236Sum, "h1:different", 1), "", "", false},
		{"wrong go.mod sum", strings.Replace(checksums236, sdkGoMod236Sum, "h1:different", 1), "", "", false},
		{"missing second checksum", strings.SplitN(checksums236, "\n", 2)[0], "", "", false},
		{"duplicate checksums", checksums236 + checksums236, "", "", false},
		{"replacement", checksums236, "\nreplace " + storeRoleSDK + " => ./local-sdk\n", "", false},
		{"workspace", checksums236, "", "go 1.18\nuse .\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := testDetectionSnapshot(t, detectionFixture, "", "v2.3.6")
			if err := os.WriteFile(filepath.Join(dir, "go.sum"), []byte(tc.sums), 0600); err != nil {
				t.Fatal(err)
			}
			if tc.moduleExtra != "" {
				module := filepath.Join(dir, "go.mod")
				base, err := os.ReadFile(module)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(module, append(base, tc.moduleExtra...), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.workspace != "" {
				if err := os.WriteFile(filepath.Join(dir, "go.work"), []byte(tc.workspace), 0600); err != nil {
					t.Fatal(err)
				}
			}
			s, err := SnapshotDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			ref := detectionSDKForSnapshot(s)
			contract := packageSDKInterface(s)
			if (ref.Status == "DECLARED_VERSION_MATCH") != tc.want || (contract != nil) != tc.want {
				t.Fatalf("unexpected reference gate: %v, %v", ref.Status, contract != nil)
			}
			if !tc.want {
				return
			}
			if ref.InterfaceSHA != sdkInterface236SHA || ref.Methods["GetSenderOrgId"] != "GetSenderOrgId() (string, error)" ||
				ref.Methods["CallContract"] == "" || contract.InterfaceSHA != ref.InterfaceSHA {
				t.Fatal("published interface methods or identity differ")
			}
			if detectionSDKForRules(s, legacyDetectionRulesR25).Status == "DECLARED_VERSION_MATCH" ||
				packageSDKInterfaceForRules(s, legacyDetectionRulesR25) != nil {
				t.Fatal("v2.3.6 support leaked into a frozen ruleset")
			}
			if pinnedReentrySourceProfile(s, ref).visibility != "" {
				t.Fatal("the interface alone was used as a runtime profile")
			}
			if checks := sdkTextChecks(s, "sdk.Success(nil) sdk.GetSenderOrgId()", ref); len(checks) != 1 ||
				checks[0] != "SDK_INSTANCE_METHOD_USED_AS_PACKAGE_SYMBOL:GetSenderOrgId" {
				t.Fatalf("wrong v2.3.6 public-symbol provenance: %v", checks)
			}
			ref.Methods["CallContract"] = "mutated local result"
			if detectionSDKForSnapshot(s).Methods["CallContract"] == "mutated local result" {
				t.Fatal("caller changed the pinned SDK method table")
			}
		})
	}
}
