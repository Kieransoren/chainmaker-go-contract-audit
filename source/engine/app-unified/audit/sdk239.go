package audit

import "strings"

const sdkModule239Sum = "h1:6tXRLeprfzD29J4COC3VWLkH8PlW9c/QmFSj9IfZHQk="
const sdkGoMod239Sum = "h1:ER8FT/fb9YYvohbXkqEsFlVybc/yv+a9V36iWvbzAGw="

// Match the published dependency only inside a simple, single-module declaration.
// Unrecognized syntax leaves the SDK unverified.
func declaresSDK239(s Snapshot) bool {return declaresSDKVersion(s, "v2.3.9")}
func declaresSDKVersion(s Snapshot, version string) bool {
	if moduleName(s.Manifest.Files) == "" || sdkReference(s).Status != "DECLARED_VERSION_NOT_AVAILABLE" {
		return false
	}
	for _, f := range s.Manifest.Files {
		if f.Path != "go.mod" {
			continue
		}
		inRequire, matches := false, 0
		directives := map[string]bool{}
		for _, raw := range strings.Split(string(f.Data), "\n") {
			fields := strings.Fields(strings.SplitN(raw, "//", 2)[0])
			if len(fields) == 0 {
				continue
			}
			if inRequire {
				if len(fields) == 1 && fields[0] == ")" {
					inRequire = false
					continue
				}
			} else {
				switch fields[0] {
				case "module", "go", "toolchain":
					if len(fields) != 2 || fields[1] == storeRoleSDK || directives[fields[0]] {
						return false
					}
					directives[fields[0]] = true
					continue
				case "require":
					fields = fields[1:]
					if len(fields) == 1 && fields[0] == "(" {
						inRequire = true
						continue
					}
				default:
					return false
				}
			}
			if len(fields) != 2 || strings.ContainsAny(fields[0], "\"()`") {
				return false
			}
			if fields[0] == storeRoleSDK {
				if fields[1] != version {
					return false
				}
				matches++
			}
		}
		return !inRequire && matches == 1
	}
	return false
}
