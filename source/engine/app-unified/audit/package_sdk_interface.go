package audit

import (
	_ "embed"
	"strings"
	"sync"
)

//go:embed sdk_reference_2_4_0.txt
var sdkInterface240Source []byte

//go:embed sdk_reference_2_3_6.txt
var sdkInterface236Source []byte

const sdkInterface240SHA = "35985c467df8bc97c985c76ecba1bc82e44fb6f6d9a54280dfa90df6e9fe681e"
const sdkModule240Sum = "h1:ITCW+PEGZ6y9m6i+vdAeAvP/D4uxsnmlcYAOQZGmVyU="
const sdkGoMod240Sum = "h1:dV/GOiunNZKFcvIOdVIIrOFVpaqoHOQNEbWi7+cRljs="
const sdkModule2310Sum = "h1:iK84Q0BCpEcxVhrpzl0UBuWYJKa0k4Uy77V3RrG0s30="
const sdkGoMod2310Sum = "h1:evyrrv1abg80rNSdl2jPq5VMDBNtm7Gtr/KEbG4Q8AQ="
const sdk230Version = "v2.3.0"
const sdk230InterfaceSHA = "8c379fdea162bcc97ca9e9a3d17679b1e2d3647a24306c5bb776a2e78bbe4f96"
const sdk230ModuleSum = "h1:1WaL9lKbzPzDmZpeK1IfbjF3ull8BEjw/LSxmMp9Ku0="
const sdk230GoModSum = "h1:kbzR4MVziSAbSTUTNNTGu/VK0NmBs8QeB22sMgu9SZQ="

const sdkInterface236SHA = "140d3ffbe35dd8d3fa64223a1c5e966ff2469f9ba50f2bc4ca0630bf458358b8"
const sdkModule236Sum = "h1:4xDT5gShW+cmh2Q99lrqU5Yhg97ryoEIt5ae3ZFQ4fY="
const sdkGoMod236Sum = "h1:MX0hWjFr8J7Zd0nOVdD1+xL+dSfVihNyYyPi0YQ9KmU="

var sdkInterface240Once sync.Once
var sdkInterface240Schema immutableSDKSchema199
var sdkInterface236Once sync.Once
var sdkInterface236Schema immutableSDKSchema199

type PackageSDKInterface struct {
	Module       string            `json:"module"`
	Version      string            `json:"version"`
	ModuleSum    string            `json:"module_sum"`
	GoModSum     string            `json:"gomod_sum"`
	InterfaceSHA string            `json:"interface_sha256"`
	Methods      map[string]string `json:"methods"`
	Scope        string            `json:"scope"`
}

func packageSDKInterface(s Snapshot) *PackageSDKInterface {
	return packageSDKInterfaceForRules(s, RuleVersion)
}

func packageSDKInterfaceForRules(s Snapshot, ruleset string) *PackageSDKInterface {
	for _, file := range s.Manifest.Files {
		if file.Path == "go.mod" {
			match := declaredSDK.FindSubmatch(file.Data)
			if len(match) > 1 {
				version := string(match[1])
				if (version == "v2.3.10" && !supportsSDK2310(ruleset)) || (version == "v2.3.6" && !usesRulesR26(ruleset)) || (version == "v2.3.9" && !usesRulesR45(ruleset)) || (version == "v2.3.8" && !usesRulesR57(ruleset)) || (version == sdk230Version && !usesSDK230Rules(ruleset)) {
					return nil
				}
				return pinnedPackageSDKInterface(s, version)
			}
			break
		}
	}
	return nil
}

func supportsSDK2310(ruleset string) bool {
	return usesStoreRoleConditions(ruleset) || ruleset == legacyDetectionRulesR19 || ruleset == legacyDetectionRulesR18 ||
		ruleset == legacyDetectionRulesR17 || ruleset == legacyDetectionRulesR16
}

func pinnedPackageSDKInterface(s Snapshot, version string) *PackageSDKInterface {
	var moduleSum, goModSum string
	switch version {
	case "v2.4.0":
		moduleSum, goModSum = sdkModule240Sum, sdkGoMod240Sum
	case "v2.3.10":
		// Its published interface source is byte-for-byte identical to v2.4.0.
		moduleSum, goModSum = sdkModule2310Sum, sdkGoMod2310Sum
	case sdk230Version:
        if !declaresSDKVersion(s, version) {
            return nil
        }
        moduleSum, goModSum = sdk230ModuleSum, sdk230GoModSum
    case "v2.3.8":
        if !declaresSDKVersion(s, version) { return nil }
        moduleSum,goModSum="h1:RnesP8BMq/ur/kHoXNj9aORefM+/GDRm0Hd0cdfwg98=", "h1:YwZGYoaE5Z5uEvY93W/MeZTTjfZiCUZNZ3jJ9v9KBNM="
    case "v2.3.9":
		if !declaresSDK239(s) {
			return nil
		}
		moduleSum, goModSum = sdkModule239Sum, sdkGoMod239Sum
	case "v2.3.6":
		moduleSum, goModSum = sdkModule236Sum, sdkGoMod236Sum
	default:
		return nil
	}
	if !storeRolePinnedModule(s, storeRoleSDK, version, moduleSum) {
		return nil
	}
	goModMatches := 0
	for _, f := range s.Manifest.Files {
		if f.Path != "go.sum" {
			continue
		}
		for _, line := range strings.Split(string(f.Data), "\n") {
			parts := strings.Fields(line)
			if len(parts) == 3 && parts[0] == storeRoleSDK && parts[1] == version+"/go.mod" {
				if parts[2] != goModSum {
					return nil
				}
				goModMatches++
			}
		}
	}
	if goModMatches != 1 {
		return nil
	}
	var schema immutableSDKSchema199
	expectedInterface := sdkInterface240SHA
	if version == sdk230Version {
        // The independently verified source interface is identical to v2.3.2.
        schema, expectedInterface = embeddedSDKSchema232(), sdk230InterfaceSHA
    } else if version == "v2.3.6" || version == "v2.3.8" {
		sdkInterface236Once.Do(func() { sdkInterface236Schema = parseSDKSchema(sdkInterface236Source) })
		schema, expectedInterface = sdkInterface236Schema, sdkInterface236SHA
	} else {
		sdkInterface240Once.Do(func() { sdkInterface240Schema = parseSDKSchema(sdkInterface240Source) })
		schema = sdkInterface240Schema
	}
	if !schema.valid || schema.digest != expectedInterface {
		return nil
	}
	methods := make(map[string]string, len(schema.methods))
	for name, signature := range schema.methods {
		methods[name] = signature
	}
	return &PackageSDKInterface{Module: storeRoleSDK, Version: version, ModuleSum: moduleSum,
		GoModSum: goModSum, InterfaceSHA: schema.digest, Methods: methods,
		Scope: "Pinned source interface only. Deployment runtime, identity provisioning and state visibility require independent evidence."}
}
