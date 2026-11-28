package audit

import "strings"

const sdk230DeclaredReference = "DECLARED_CHECKSUM_MATCH_BUILD_SELECTION_UNVERIFIED"

// Present the checksummed direct declaration even if go.sum contains additional
// SDK releases. Those entries do not establish the selected module build list.
// Keep this status outside the exact-version and deployment proof gates.
func declaredSDK230Source(s Snapshot, ref SDKReference) SDKReference {
	if !declaresSDKVersion(s, sdk230Version) {
		return ref
	}
	var moduleCount, metadataCount int
	for _, f := range s.Manifest.Files {
		if f.Path != "go.sum" {
			continue
		}
		for _, l := range strings.Split(string(f.Data), "\n") {
			fields := strings.Fields(l)
			if len(fields) != 3 || fields[0] != storeRoleSDK {
				continue
			}
			switch fields[1] {
			case sdk230Version:
				if fields[2] != sdk230ModuleSum {
					return ref
				}
				moduleCount++
			case sdk230Version + "/go.mod":
				if fields[2] != sdk230GoModSum {
					return ref
				}
				metadataCount++
			}
		}
	}
	schema := embeddedSDKSchema232()
	if moduleCount != 1 || metadataCount != 1 || !schema.valid || schema.digest != sdk230InterfaceSHA {
		return ref
	}
	methods := make(map[string]string, len(schema.methods))
	for name, signature := range schema.methods {
		methods[name] = signature
	}
	ref.Status, ref.InterfaceSHA, ref.Methods = sdk230DeclaredReference, schema.digest, methods
	return ref
}
