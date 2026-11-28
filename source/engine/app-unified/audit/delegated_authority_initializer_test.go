package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func initializerFixture() string {
	source := roleReadFixture()
	source = strings.Replace(source, `case "publish": return app.publish()`,
		`case "publish": return app.publish()
    case "initialize": return app.setup(roleRecord{Publisher: "records"})`, 1)
	source = strings.Replace(source, "save(key, value string)", "save(key string, value interface{})", 1)
	source = strings.Replace(source, `PutStateByte(key, "payload", value)`, `PutStateByte(key, roleField, value)`, 1)
	return source + `
func (Router) InitContract() protogo.Response { return execute("initialize") }
func (s *service) setup(config roleRecord) ([]byte, error) {
    if config.Publisher != s.env.Org { return nil, errors.New("restricted") }
    present, err := s.env.Writer.Get(roleKey)
    if err != nil { return nil, err }
    if len(present) > 0 { return nil, errors.New("already initialized") }
    if err := s.save(roleKey, &config); err != nil { return nil, err }
    return []byte("initialized"), nil
}
`
}

func TestDelegatedRoleInitializationEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, original, replacement string
		bound, lifecycle            bool
	}{
		{"same record and role", "", "", true, true},
		{"ordinary dispatcher only", `return execute("initialize") }`, `return execute("publish") }`, true, false},
		{"different guard field", `config.Publisher != s.env.Org`, `config.Publisher != "records"`, false, false},
		{"record presence unchecked", `if len(present) > 0 { return nil, errors.New("already initialized") }`, `_ = present`, false, false},
		{"different write key", `s.save(roleKey, &config)`, `s.save("alternate_rules", &config)`, false, false},
		{"different SDK field", `PutStateByte(key, roleField, value)`, `PutStateByte(key, "another_field", value)`, false, false},
		{"changed role after guard", `if err := s.save(roleKey, &config)`, `config.Publisher = "other"; if err := s.save(roleKey, &config)`, false, false},
		{"different encoded value", `json.Marshal(value)`, `json.Marshal("normalized")`, false, false},
		{"custom encoder", "", "\nfunc (r *roleRecord) MarshalJSON() ([]byte, error) { return nil, nil }\n", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := initializerFixture()
			if tc.original != "" {
				if !strings.Contains(source, tc.original) {
					t.Fatal("fixture change did not match")
				}
				source = strings.Replace(source, tc.original, tc.replacement, 1)
			} else {
				source += tc.replacement
			}
			dir, _ := delegatedCoverageFixture(t, source)
			for name, payload := range map[string]string{
				"keys.go": "package app\nconst roleKey = \"publication_rules\"\nconst roleField = \"settings\"\n",
				"go.sum":  storeRoleSDK + " v2.3.4 " + delegatedOrganizationSDKSum + "\n",
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(payload), 0600); err != nil {
					t.Fatal(err)
				}
			}
			snapshot, err := SnapshotDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			result := Scan(snapshot)
			if len(result.SecurityPaths) != 1 || len(result.SecurityPaths[0].Authorities) != 1 || result.SecurityPaths[0].Status != delegatedAuthorityReview {
				t.Fatalf("role audit coverage changed: %+v", result.SecurityPaths)
			}
			read := result.SecurityPaths[0].Authorities[0].RoleRead
			if read == nil || (len(read.Initializers) == 1) != tc.bound {
				t.Fatalf("incorrect initialization evidence: %+v", read)
			}
			if tc.bound {
				proof := read.Initializers[0]
				if proof.Entry != "initialize" || len(proof.CheckedGuards) != 4 || (len(proof.LifecycleCalls) == 1) != tc.lifecycle {
					t.Fatalf("incorrect initialization route: %+v", proof)
				}
				for _, evidence := range proof.evidence() {
					if err := ValidateEvidence(snapshot, evidence); err != nil {
						t.Fatal(err)
					}
				}
			}
			legacy := scan(snapshot, legacyDetectionRulesR24)
			if len(legacy.SecurityPaths) != 1 || len(legacy.SecurityPaths[0].Authorities[0].RoleRead.Initializers) != 0 {
				t.Fatal("legacy report acquired a new proof")
			}
		})
	}
}
