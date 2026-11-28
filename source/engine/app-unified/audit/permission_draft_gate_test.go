package audit

import (
	"strings"
	"testing"
)

func TestR81PermissionGatePreservesPositiveAndUnresolvedPaths(t *testing.T) {
	const sample = `package sample
import "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
type reader interface {
	Fetch() protogo.Response
}
type Contract struct{}
func (c *Contract) InvokeContract(method string) protogo.Response {
	switch method {
	case "list":
		return c.list()
	case "update":
		return c.update()
	default:
		return protogo.Response{}
	}
}
func (c *Contract) update() protogo.Response {
	if !allowed() { return protogo.Response{} }
	return c.result()
}
func (c *Contract) result() protogo.Response { return protogo.Response{} }
`
	evidence := func(quote string) Evidence {
		t.Helper()
		start := strings.Index(sample, quote)
		if start < 0 {
			t.Fatalf("missing quote %q", quote)
		}
		line := strings.Count(sample[:start], "\n") + 1
		return Evidence{"entry.go", start, start + len(quote), line, line, quote}
	}
	source := Snapshot{Manifest: Manifest{Files: []File{{Path: "entry.go", Data: []byte(sample)}}},
		Policy: Policy{Protected: map[string]string{"update": "require-admin"}}}
	protected := SecurityPath{Category: "CM-G06", Entry: "update", Status: storeRolePathPresent,
		SDKVersion: "v2.3.2", SDKInterfaceSHA: strings.Repeat("a", 64), StoreRole: &StoreRoleProof{},
		Route: []Evidence{evidence(`"update"`), evidence("return c.update()")}, Effects: []Evidence{evidence("return c.result()")},
		Authorities: []AuthorityBinding{{Decision: evidence("if !allowed() { return protogo.Response{} }")}}}
	unchecked := protected
	unchecked.Status = storeRolePathMissing
	unchecked.FindingID = "existing-rule-candidate"
	for _, tt := range []struct {
		name, category, origin, quote string
		paths                         []SecurityPath
		want                          string
	}{
		{"declaration", "CM-G06", "LLM", "\tFetch() protogo.Response", nil, permissionDeclarationOnly},
		{"unbound entry", "CM-G06", "LLM", "\t\treturn c.list()", nil, permissionPolicyUnbound},
		{"guarded route", "CM-G06", "LLM", "\t\treturn c.update()", []SecurityPath{protected}, permissionGuardConflict},
		{"retain unguarded path", "CM-G06", "LLM", "\t\treturn c.update()", []SecurityPath{protected, unchecked}, ""},
		{"retain unresolved route", "CM-G06", "LLM", "\t\treturn c.update()", nil, ""},
		{"retain rule", "CM-G06", "RULE", "\t\treturn c.update()", []SecurityPath{protected}, ""},
		{"retain reentry", "CM-G07", "LLM", "\t\treturn c.update()", []SecurityPath{protected}, ""},
		{"retain shared helper", "CM-G06", "LLM", "func (c *Contract) result() protogo.Response { return protogo.Response{} }", nil, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			finding := Finding{Category: tt.category, Origin: tt.origin, Evidence: evidence(tt.quote)}
			if got, _ := permissionDraftHold(source, tt.paths, finding); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}
