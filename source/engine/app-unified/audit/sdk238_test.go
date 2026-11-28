package audit

import (
	"strings"
	"testing"
)

func TestSDK238BindingAndReportCompatibility(t *testing.T) {
	const mod = "module example\ngo 1.18\nrequire " + storeRoleSDK + " v2.3.8\n"
	const sum = storeRoleSDK + " v2.3.8 h1:RnesP8BMq/ur/kHoXNj9aORefM+/GDRm0Hd0cdfwg98=\n" +
		storeRoleSDK + " v2.3.8/go.mod h1:YwZGYoaE5Z5uEvY93W/MeZTTjfZiCUZNZ3jJ9v9KBNM=\n"
	for _, tc := range []struct {
		name, gm, sums string
		ok             bool
	}{
		{"exact", mod, sum, true},
		{"bad module sum", mod, strings.Replace(sum, "Rnes", "Abcd", 1), false},
		{"bad manifest sum", mod, strings.Replace(sum, "YwZG", "Abcd", 1), false},
		{"missing sums", mod, "", false},
		{"duplicate sum", mod, sum + sum, false},
		{"replaced SDK", mod + "replace " + storeRoleSDK + " => ./overlay\n", sum, false},
		{"excluded SDK", mod + "exclude " + storeRoleSDK + " v2.3.8\n", sum, false},
		{"unrecognized version", strings.Replace(mod, "v2.3.8", "v2.3.80", 1), sum, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Snapshot{}
			s.Manifest.Files = []File{{Path: "go.mod", Data: []byte(tc.gm)}, {Path: "go.sum", Data: []byte(tc.sums)}}
			ref := detectionSDKForSnapshot(s)
			if (ref.Status == "DECLARED_VERSION_MATCH") != tc.ok || (packageSDKInterface(s) != nil) != tc.ok {
				t.Fatalf("incorrect binding %s", ref.Status)
			}
			if tc.ok && (ref.InterfaceSHA != sdkInterface236SHA || ref.Methods["Sender"] == "" || ref.Methods["PutStateByte"] == "" || !sdkHasStringErrorHelper(ref) || pinnedReentrySourceProfile(s, ref).visibility != "") {
				t.Fatal("source interface, helper or runtime attribution changed")
			}
			if detectionSDKForRules(s, legacyDetectionRulesR45).Status == "DECLARED_VERSION_MATCH" || packageSDKInterfaceForRules(s, legacyDetectionRulesR45) != nil {
				t.Fatal("changed historical SDK evidence")
			}
		})
	}
}
