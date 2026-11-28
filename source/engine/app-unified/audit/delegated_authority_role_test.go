package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const roleRecordReader = `
func (s *service) role() (*roleRecord, error) { return s.readRole() }
func (s *service) readRole() (*roleRecord, error) {
    var config roleRecord
    found, err := s.decodeLedger(roleKey, &config)
    if err != nil { return nil, err }
    if !found { return nil, errors.New("configuration unavailable") }
    return &config, nil
}
func (s *service) decodeLedger(key string, target interface{}) (bool, error) {
    if s.env.Writer == nil { return false, errors.New("storage missing") }
    raw, err := s.env.Writer.Get(key)
    if err != nil { return false, err }
    if len(raw) == 0 { return false, nil }
    if err := json.Unmarshal(raw, target); err != nil { return false, err }
    return true, nil
}
func (ledger) Get(key string) ([]byte, error) {
    return sdk.Instance.GetStateByte(key, roleField)
}
`

func roleReadFixture() string {
	source := strings.Replace(organizationAuditFixture, "interface { Put(string, []byte) error }",
		"interface { Put(string, []byte) error; Get(string) ([]byte, error) }", 1)
	source = strings.Replace(source, "Publisher string }", "Publisher string `json:\"publisher_org\"` }", 1)
	return strings.Replace(source, `func (s *service) role() (roleRecord, error) { return roleRecord{Publisher: "records"}, nil }`, roleRecordReader, 1)
}

func TestDelegatedRoleReadEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, old, replacement string
		bound                  bool
	}{
		{"checked SDK read", "", "", true},
		{"dynamic state key", "s.decodeLedger(roleKey,", `s.decodeLedger(roleKey+"/next",`, false},
		{"decoded bytes differ", "json.Unmarshal(raw, target)", `json.Unmarshal([]byte("{}"), target)`, false},
		{"decode failure ignored", "json.Unmarshal(raw, target); err != nil { return false, err }", "json.Unmarshal(raw, target); err != nil { return true, nil }", false},
		{"missing record accepted", `return nil, errors.New("configuration unavailable")`, "return &config, nil", false},
		{"custom decoder", "func (ledger) Get", "func (r *roleRecord) UnmarshalJSON(raw []byte) error { return nil }; func (ledger) Get", false},
		{"ambiguous JSON field", "Publisher string `json:\"publisher_org\"`", "Publisher string `json:\"publisher_org\"`; Other string `json:\"PUBLISHER_ORG\"`", false},
		{"adapter key replaced", "sdk.Instance.GetStateByte(key, roleField)", "sdk.Instance.GetStateByte(roleKey, roleField)", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := roleReadFixture()
			if tc.old != "" {
				if !strings.Contains(source, tc.old) {
					t.Fatal("fixture change did not match")
				}
				source = strings.Replace(source, tc.old, tc.replacement, 1)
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
			current := Scan(snapshot)
			if len(current.SecurityPaths) != 1 || len(current.SecurityPaths[0].Authorities) != 1 {
				t.Fatalf("original organization lookup changed: %+v", current.SecurityPaths)
			}
			row := current.SecurityPaths[0]
			proof := row.Authorities[0].RoleRead
			if (proof != nil) != tc.bound || row.Status != delegatedAuthorityReview {
				t.Fatalf("incorrect state role proof: %+v", proof)
			}
			if proof != nil {
				if proof.StateKey != "publication_rules" || proof.StateField != "settings" || proof.JSONField != "publisher_org" ||
					proof.KeyValue.File != "keys.go" || proof.FieldValue.File != "keys.go" || len(proof.CheckedGuards) != 7 ||
					!strings.Contains(proof.CheckedGuards[3].Quote, "json.Unmarshal") || !strings.Contains(proof.CheckedGuards[5].Quote, "if !found") {
					t.Fatalf("unexpected binding: %+v", proof)
				}
				for _, evidence := range proof.evidence() {
					if err := ValidateEvidence(snapshot, evidence); err != nil {
						t.Fatal(err)
					}
				}
			}
			legacy := scan(snapshot, legacyDetectionRulesR23)
			if len(legacy.SecurityPaths) != 1 || legacy.SecurityPaths[0].Authorities[0].RoleRead != nil {
				t.Fatal("legacy report acquired a new proof")
			}
		})
	}
}
