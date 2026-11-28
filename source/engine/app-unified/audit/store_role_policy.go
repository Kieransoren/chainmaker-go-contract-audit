package audit

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"
)

const storeRolePrefix = "@storemap-role/"
const storeRoleV1 = storeRolePrefix + "v1"
const storeRoleV2 = storeRolePrefix + "v2"
const storeRoleSDK = "chainmaker.org/chainmaker/contract-sdk-go/v2"
const storeRoleUtilities = "chainmaker.org/chainmaker/contract-utils"
const storeRoleUtilityVersion = "v1.0.1-0.20220928033908-5be26fe6b8c9"
const storeRoleUtilitySum = "h1:8WkNsKKpwXAd7gkNcFHEMjCifBXksgdmi7K8BmX+DGQ="
const storeRoleSDKSum = "h1:eyiiWo42pbjtwSLyP80VCIxRt5go1CawL0VTtdRlblw="
const storeRoleSDKSourceSHA = "3fb518dfb01957dd9ed78d175a5bcf93a455cdb584cc95998f0c60fd5ead95a2"

//go:embed storagemap_sdk_232.txt
var storeMapSDK232 []byte

var storeRoleLabel = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

type StoreMapRolePolicy struct {
	Identity     string `json:"identity_method"`
	RoleMap      string `json:"authority_map"`
	RoleKey      string `json:"authority_key"`
	ProtectedMap string `json:"protected_map"`
	ProtectedKey string `json:"protected_key"`
}

func parseStoreMapRole(value string) (StoreMapRolePolicy, bool) {
	parts := strings.Fields(value)
	if len(parts) != 4 {
		return StoreMapRolePolicy{}, false
	}
	roleMap, roleKey, a := strings.Cut(parts[2], "/")
	writeMap, writeKey, b := strings.Cut(parts[3], "/")
	if !a || !b || !storeRoleLabel.MatchString(roleMap) || !storeRoleLabel.MatchString(roleKey) || !storeRoleLabel.MatchString(writeMap) {
		return StoreMapRolePolicy{}, false
	}
	switch parts[0] {
	case storeRoleV1:
		if parts[1] != "Sender" || !storeRoleLabel.MatchString(writeKey) {
			return StoreMapRolePolicy{}, false
		}
	case storeRoleV2:
		if (parts[1] != "Origin" && parts[1] != "Sender") || !strings.HasPrefix(writeKey, "$") || !storeRoleLabel.MatchString(writeKey[1:]) {
			return StoreMapRolePolicy{}, false
		}
	default:
		return StoreMapRolePolicy{}, false
	}
	return StoreMapRolePolicy{parts[1], roleMap, roleKey, writeMap, writeKey}, true
}

func validateStoreMapRoles(p Policy) error {
	for _, value := range p.Protected {
		if strings.HasPrefix(strings.TrimSpace(value), storeRolePrefix) {
			if _, ok := parseStoreMapRole(value); !ok {
				return fmt.Errorf("invalid StoreMap role selector")
			}
		}
	}
	return nil
}

func storeMapRoles(p Policy) map[string]StoreMapRolePolicy {
	out := map[string]StoreMapRolePolicy{}
	for name, value := range p.Protected {
		if role, ok := parseStoreMapRole(value); ok {
			out[name] = role
		}
	}
	return out
}

// These profiles are evaluated only against the exact declaration and checksum
// pair. Replacements and alternate module versions leave the premise unknown.
func storeRolePinnedModule(s Snapshot, module, version, sum string) bool {
	if hasGoWorkspace(s.Manifest.Files) {
		return false
	}
	var requires, checksums int
	for _, f := range s.Manifest.Files {
		if f.Path != "go.mod" && f.Path != "go.sum" {
			continue
		}
		for _, line := range strings.Split(string(f.Data), "\n") {
			parts := strings.Fields(strings.SplitN(line, "//", 2)[0])
			if f.Path == "go.mod" {
				if strings.Contains(line, "=>") {
					return false
				}
				if len(parts) > 0 && parts[0] == "require" {
					parts = parts[1:]
				}
				if len(parts) == 2 && parts[0] == module && parts[1] == version {
					requires++
				}
			} else if len(parts) == 3 && parts[0] == module && !strings.HasSuffix(parts[1], "/go.mod") {
				if parts[1] != version || parts[2] != sum {
					return false
				}
				checksums++
			}
		}
	}
	return requires == 1 && checksums == 1
}
