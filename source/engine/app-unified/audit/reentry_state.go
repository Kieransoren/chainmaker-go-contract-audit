package audit

import (
	_ "embed"
	"reflect"
)

const reentryVisibilityUnverified = "PRE_CALL_WRITE_VISIBILITY_UNVERIFIED"
const reentryVisibilityBuffered = "SDK_V232_INVOCATION_WRITE_BUFFER"
const reentryProfilePin = "f513c134410b54d5f14b0931553a9780dde4d198dbaa6e4a3f44563d2e597c1c"
const reentryVisibilityBuffered240 = "SDK_V240_INVOCATION_WRITE_BUFFER"
const reentryProfile240Pin = "cfd7fd4050b98c08bcd9469846d10b3a331d49aee8af2f08d7d73e69d6cb0681"
const reentryVisibilityBuffered2310 = "SDK_V2310_INVOCATION_WRITE_BUFFER"
const reentryProfile2310Pin = "491b74beb5217897e35407a5be097ef82ce2189ea60f5edb60f0da4b0d55b9f3"

//go:embed reentry_runtime_2_3_2.json
var reentryRuntime232 []byte

//go:embed reentry_sdk_2_4_0.json
var reentrySDK240 []byte

//go:embed reentry_sdk_2_3_10.json
var reentrySDK2310 []byte

type reentrySourceProfile struct {
	visibility string
	moduleSum  string
	sourceSHA  string
}

// ReentryStateObservation describes the state operations in Effects. The
// application callback, deployment pairing, and state outcome remain open.
type ReentryStateObservation struct {
	PreCallWrites     int    `json:"pre_call_writes"`
	PostCallWrite     bool   `json:"post_call_write"`
	Visibility        string `json:"pre_call_write_visibility"`
	SDKModuleSum      string `json:"sdk_module_sum,omitempty"`
	RuntimeProfileSHA string `json:"source_profile_sha256,omitempty"`
}

func pinnedReentrySourceProfile(s Snapshot, ref SDKReference) reentrySourceProfile {
	if ref.Status == "DECLARED_VERSION_MATCH" {
		switch ref.DeclaredVersion {
		case "v2.3.2":
			if Hash(reentryRuntime232) == reentryProfilePin && storeRolePinnedModule(s, storeRoleSDK, "v2.3.2", storeRoleSDKSum) {
				return reentrySourceProfile{reentryVisibilityBuffered, storeRoleSDKSum, reentryProfilePin}
			}
		case "v2.4.0":
			// This reference is issued by detectionSDKForSnapshot after matching both module checksums.
			if ref.InterfaceSHA == sdkInterface240SHA && Hash(reentrySDK240) == reentryProfile240Pin {
				return reentrySourceProfile{reentryVisibilityBuffered240, sdkModule240Sum, reentryProfile240Pin}
			}
		case "v2.3.10":
			if ref.InterfaceSHA == sdkInterface240SHA && Hash(reentrySDK2310) == reentryProfile2310Pin {
				return reentrySourceProfile{reentryVisibilityBuffered2310, sdkModule2310Sum, reentryProfile2310Pin}
			}
		}
	}
	return reentrySourceProfile{}
}

type reentryOrder struct {
	read, external, after detectionEffect
	prior                 []detectionEffect
}

func (o reentryOrder) semanticsPinned(profile reentrySourceProfile) bool {
	if profile.visibility == "" || len(o.prior) == 0 {
		return false
	}
	for _, write := range o.prior {
		switch write.method {
		case "PutState", "PutStateByte":
		case "PutStateFromKey", "PutStateFromKeyByte":
			if profile.visibility != reentryVisibilityBuffered2310 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (o reentryOrder) effects() []detectionEffect {
	ordered := append([]detectionEffect{o.read}, o.prior...)
	ordered = append(ordered, o.external)
	if o.after.call != nil {
		ordered = append(ordered, o.after)
	}
	return ordered
}

func validReentryRows(s Snapshot, r Report) bool {
	selectRows := func(paths []SecurityPath) []SecurityPath {
		var rows []SecurityPath
		for _, p := range paths {
			if p.Category == "CM-G07" || p.ReentryState != nil {
				rows = append(rows, p)
			}
		}
		return rows
	}
	actual := selectRows(r.Quality.SecurityPaths)
	if len(actual) == 0 {
		var reported bool
		for _, f := range r.Findings {
			reported = reported || f.Category == "CM-G07"
		}
		for _, c := range r.Quality.Candidates {
			reported = reported || c.Original.Category == "CM-G07"
		}
		if !reported {
			return true
		}
	}
	return reflect.DeepEqual(actual, selectRows(scan(s, r.RulesetVersion).SecurityPaths))
}
