package audit

import (
	"strings"
	"testing"
)

func TestDelegatedIdentityExclusivity(t *testing.T) {
	const source = `package p
import("errors";"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk")
func principal()(string,string,error){
  org,e:=sdk.Instance.GetSenderOrgId()
  if e!=nil{return "","",e}
  key,e:=sdk.Instance.GetSenderPk()
  return org,key,e
}
func gate()error{
  org,key,e:=principal()
  if e!=nil{return e}
  if org!="group" && key!="key-label"{return errors.New("reject")}
  return nil
}`
	for _, tc := range []struct {
		name, before, after string
		want                bool
	}{
		{"closed_delegation", "", "", true},
		{"both_required_in_source", " && ", " || ", false},
		{"dropped_helper_error", "return org,key,e", "return org,key,nil", false},
		{"wrong_guard_binding", `key!="key-label"`, `org!="key-label"`, false},
		{"dropped_gate_error", `if e!=nil{return e}`, `if e!=nil{return nil}`, false},
		{"other_identity_origin", "GetSenderPk", "GetSenderOrgId", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := source
			if tc.before != "" {
				text = strings.Replace(text, tc.before, tc.after, 1)
			}
			s := flowSnapshot211(t, map[string]string{"p.go": text, "go.mod": "module p\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n",
				"audit-policy.json": `{"protected_methods":{"apply":"gate"}}`})
			s.semanticGuards218 = true
			f := flowFinding211(t, s, "p.go", "org,key,e:=principal()", "CM-G06")
			if delegatedIdentityAtLeastOne(s, f) != tc.want {
				t.Fatal("wrong delegated source binding")
			}
			f.Preconditions = "二者之一即可通过，因而可绕过另一项检查。"
			failures := delegatedIdentityScopeFailures(s, f, "")
			if (len(failures) == 1) != tc.want {
				t.Fatal("wrong ambiguous condition decision", failures)
			}
			f.Preconditions = "二者之一即可通过；两项都匹配也可以通过。"
			if len(delegatedIdentityScopeFailures(s, f, "")) != 0 {
				t.Fatal("fact about at-least-one was blocked")
			}
			f.Preconditions = "二者之一即可通过，但以下仅说明恰好一项匹配且另一项不匹配时可绕过另一项检查。"
			if len(delegatedIdentityScopeFailures(s, f, "")) != 0 {
				t.Fatal("an explicit exclusive input condition was blocked")
			}
		})
	}
}
