package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const organizationAuditFixture = `package app
import (
    "encoding/json"
    "errors"
    "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
    "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)
type Router struct{}
type Writer interface { Put(string, []byte) error }
type env struct { Org string; Writer Writer }
type ledger struct{}
type service struct { env env }
type roleRecord struct { Publisher string }

func (Router) InvokeContract(method string) protogo.Response { return execute(method) }
func execute(method string) protogo.Response {
    context, err := transaction()
    if err != nil { return sdk.Error(err.Error()) }
    result, err := dispatch(method, context)
    if err != nil { return sdk.Error(err.Error()) }
    return sdk.Success(result)
}
func transaction() (env, error) {
    org, err := sdk.Instance.GetSenderOrgId()
    if err != nil { return env{}, err }
    return env{Org: org, Writer: ledger{}}, nil
}
func dispatch(method string, context env) ([]byte, error) {
    app := newService(context)
    switch method {
    case "publish": return app.publish()
    }
    return nil, errors.New("unknown")
}
func newService(context env) *service { return &service{env: context} }
func (s *service) role() (roleRecord, error) { return roleRecord{Publisher: "records"}, nil }
func (s *service) onlyPublisher(expected string) error {
    if s.env.Org != expected { return errors.New("restricted") }
    return nil
}
func (s *service) publish() ([]byte, error) {
    role, err := s.role()
    if err != nil { return nil, err }
    if err := s.onlyPublisher(role.Publisher); err != nil { return nil, err }
    if err := s.save("public-notice", "message"); err != nil { return nil, err }
    return []byte("saved"), nil
}
func (s *service) save(key, value string) error {
    raw, err := json.Marshal(value)
    if err != nil { return err }
    if err := s.env.Writer.Put(key, raw); err != nil { return err }
    return nil
}
func (ledger) Put(key string, value []byte) error {
    return sdk.Instance.PutStateByte(key, "payload", value)
}
`

func TestDelegatedOrganizationEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, old, replacement string
		identity, write        bool
	}{
		{"supported", "", "", true, true},
		{"different SDK field", "GetSenderOrgId()", "GetSenderRole()", false, false},
		{"context identity unbound", "Org: org,", `Org: org + "/alias",`, false, false},
		{"different comparison", "s.env.Org != expected", "s.env.Org == expected", false, false},
		{"rebound context", "role, err := s.role()", `s.env.Org = "fallback"; role, err := s.role()`, false, false},
		{"local writer without SDK", `return sdk.Instance.PutStateByte(key, "payload", value)`, `return errors.New("disabled")`, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := organizationAuditFixture
			if tc.old != "" {
				source = strings.Replace(source, tc.old, tc.replacement, 1)
			}
			dir, _ := delegatedCoverageFixture(t, source)
			line := storeRoleSDK + " v2.3.4 " + delegatedOrganizationSDKSum + "\n"
			if err := os.WriteFile(filepath.Join(dir, "go.sum"), []byte(line), 0600); err != nil {
				t.Fatal(err)
			}
			snapshot, err := SnapshotDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			result := Scan(snapshot)
			if len(result.SecurityPaths) != 1 {
				t.Fatalf("expected one scope to review: %+v", result.SecurityPaths)
			}
			path := result.SecurityPaths[0]
			if path.Entry != "publish" || path.Status != delegatedAuthorityReview || (len(path.Authorities) == 1) != tc.identity ||
				(len(path.Effects) == 1) != tc.write || path.FindingID != "" {
				t.Fatalf("incorrect evidence boundary: %+v", path)
			}
			if tc.identity && (path.Authorities[0].Kind != delegatedOrganizationGuard || path.Authorities[0].Authority.Quote != "role.Publisher") {
				t.Fatal("citation did not bind the actual organization and role selector")
			}
			legacy := scan(snapshot, legacyDetectionRulesR22)
			if len(legacy.SecurityPaths) != 1 || len(legacy.SecurityPaths[0].Authorities) != 0 {
				t.Fatal("historical report semantics changed")
			}
		})
	}
}
