package audit

import (
	"strings"
	"testing"
)

func sdk230Snapshot() Snapshot {
	return Snapshot{Manifest: Manifest{Files: []File{
		{Path: "go.mod", Data: []byte("module example\ngo 1.18\nrequire " + storeRoleSDK + " " + sdk230Version + "\n")},
		{Path: "go.sum", Data: []byte(storeRoleSDK + " " + sdk230Version + " " + sdk230ModuleSum + "\n" +
			storeRoleSDK + " " + sdk230Version + "/go.mod " + sdk230GoModSum + "\n")},
	}}}
}

func TestSDK230BindsDeclaredInterfaceAndExactPublicNames(t *testing.T) {
	source := sdk230Snapshot()
	ref := detectionSDKForRules(source, RuleVersion)
	bound := packageSDKInterfaceForRules(source, RuleVersion)
	if bound == nil || ref.Status != "DECLARED_VERSION_MATCH" || ref.InterfaceSHA != sdk230InterfaceSHA ||
		bound.GoModSum != sdk230GoModSum || bound.ModuleSum != sdk230ModuleSum {
		t.Fatalf("missing checksum-bound SDK: %+v", ref)
	}
	if ref.Methods["GetSenderPk"] != "GetSenderPk() (string, error)" ||
		ref.Methods["CallContract"] != "CallContract(contractName, method string, args map[string][]byte) protogo.Response" ||
		ref.Methods["GetStateWithExists"] != "" || ref.Methods["GetStateFromKeyWithExists"] != "" || !sdkHasStringErrorHelper(ref) {
		t.Fatal("the release was verified against a different method inventory")
	}
	if len(sdkTextChecks(source, "sdk.Instance.GetSenderPk()，sdk.Error(\"failure\")", ref)) != 0 ||
		!strings.Contains(strings.Join(sdkTextChecks(source, "sdk.Instance.GetStateWithExists()", ref), ","), "UNKNOWN_SDK_METHOD:GetStateWithExists") {
		t.Fatal("the SDK advice filter did not apply the exact release")
	}
	if old := detectionSDKForRules(source, legacyDetectionRulesR73); old.Status != "DECLARED_VERSION_NOT_AVAILABLE" ||
		packageSDKInterfaceForRules(source, legacyDetectionRulesR73) != nil {
		t.Fatal("previous rules incorrectly used the new release binding")
	}
}

func TestSDK230RejectsIncorrectOrAmbiguousDependencyEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, old, next string
		index           int
	}{
		{"module checksum", sdk230ModuleSum, "h1:other", 1},
		{"go.mod checksum", sdk230GoModSum, "h1:other", 1},
		{"replacement", "go 1.18", "go 1.18\nreplace " + storeRoleSDK + " => ./local-sdk", 0},
		{"duplicate checksum", sdk230GoModSum + "\n", sdk230GoModSum + "\n" + storeRoleSDK + " " + sdk230Version + "/go.mod " + sdk230GoModSum + "\n", 1},
		{"alternate release", sdk230Version + " " + sdk230ModuleSum, "v2.3.4 " + sdk230ModuleSum, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := sdk230Snapshot()
			file := &source.Manifest.Files[tc.index]
			file.Data = []byte(strings.Replace(string(file.Data), tc.old, tc.next, 1))
			if packageSDKInterfaceForRules(source, RuleVersion) != nil ||
				detectionSDKForRules(source, RuleVersion).Status == "DECLARED_VERSION_MATCH" {
				t.Fatal("unverified SDK dependency was treated as pinned")
			}
		})
	}
}

func TestSDK230AdditionalSumProvidesDeclaredReferenceOnly(t *testing.T) {
	source := sdk230Snapshot()
	source.Manifest.Files[1].Data = append(source.Manifest.Files[1].Data, []byte(storeRoleSDK+" v2.3.2 h1:other\n")...)
	ref := detectionSDKForRules(source, RuleVersion)
	if ref.Status != sdk230DeclaredReference || ref.InterfaceSHA != sdk230InterfaceSHA || ref.Methods["GetSenderPk"] == "" ||
		packageSDKInterfaceForRules(source, RuleVersion) != nil || sdkHasStringErrorHelper(ref) {
		t.Fatalf("a declared reference was missing or promoted to a selected dependency: %+v", ref)
	}
	if detectionSDKForRules(source, legacyDetectionRulesR73).Status != "DECLARED_VERSION_NOT_AVAILABLE" {
		t.Fatal("archived report received the current SDK lookup")
	}
}
