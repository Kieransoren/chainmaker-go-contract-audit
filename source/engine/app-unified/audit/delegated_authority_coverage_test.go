package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const delegatedCoverageSource = `package app
import (
    "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
    "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)
type App struct{}
func (a *App) InvokeContract(method string) protogo.Response {
    return execute(method)
}
func execute(method string) protogo.Response {
    org, err := sdk.Instance.GetSenderOrgId()
    if err != nil { return sdk.Error("identity unavailable") }
    result, err := dispatch(org, method)
    if err != nil { return sdk.Error("rejected") }
    return sdk.Success(result)
}
func dispatch(org, selector string) ([]byte, error) {
    var result []byte
    switch selector {
    case "publish", "close": return []byte(org), nil
    case "view": return result, nil
    }
    return nil, nil
}
`

func delegatedCoverageFixture(t *testing.T, source string) (string, Snapshot) {
	t.Helper()
	dir := t.TempDir()
	contents := map[string]string{
		"main.go":           source,
		"audit-policy.json": `{"protected_methods":{"publish":"onlyPublisher","close":"onlyPublisher"}}`,
		"go.mod":            "module app\ngo 1.18\nrequire " + storeRoleSDK + " v2.3.4\n",
	}
	for name, text := range contents {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir, s
}

func TestDelegatedAuthorityCoverageIsUnresolvedAndBound(t *testing.T) {
	dir, snapshot := delegatedCoverageFixture(t, delegatedCoverageSource)
	previous := scan(snapshot, legacyDetectionRulesR21)
	if len(previous.SecurityPaths) != 0 || previous.Coverage[5].Status != "EXECUTED" {
		t.Fatal("historical audit semantics changed")
	}
	store := Store{Root: t.TempDir()}
	r, err := runUnified(context.Background(), store, Request{Path: dir, Project: "delegated-coverage", Mode: "audit", Model: ModelConfig{Kind: "off"}}, nil)
	if err != nil || r.Quality == nil || r.Quality.Execution != "PARTIAL" || r.Coverage[5].Status != "NEEDS_SOURCE_REVIEW" || len(r.Findings) != 0 {
		t.Fatalf("unproven scope lost or promoted: %v %+v", err, r)
	}
	if len(r.Quality.SecurityPaths) != 2 {
		t.Fatalf("unexpected routed entries: %+v", r.Quality.SecurityPaths)
	}
	for i, method := range []string{"close", "publish"} {
		path := r.Quality.SecurityPaths[i]
		if path.Status != delegatedAuthorityReview || path.Entry != method || path.FindingID != "" || len(path.Effects) != 0 || len(path.Route) != 3 ||
			path.Route[0].Quote != "execute(method)" || path.Route[1].Quote != "dispatch(org, method)" || path.Route[2].Quote != `"`+method+`"` {
			t.Fatalf("unbound delegated scope: %+v", path)
		}
	}
	if _, _, err := store.Load(r.ID); err != nil {
		t.Fatal(err)
	}
	r.Quality.SecurityPaths[0].Status = "AUTHORITY_BOUND_TO_WRITE"
	if validSecurityPathProjection(snapshot, r, false) {
		t.Fatal("an unverified authority assertion was accepted")
	}
}

func TestDelegatedAuthorityCoverageRequiresOriginalMethod(t *testing.T) {
	for _, tt := range []struct {
		name, old, replacement string
	}{
		{"transformed", "dispatch(org, method)", `dispatch(org, method+"x")`},
		{"reassigned", "result, err := dispatch", `method = "other"; result, err := dispatch`},
		{"wrong selector", "switch selector", "switch org"},
		{"parameter address escapes", "org, err := sdk.Instance.GetSenderOrgId()", "p := &method; _ = p; org, err := sdk.Instance.GetSenderOrgId()"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, s := delegatedCoverageFixture(t, strings.Replace(delegatedCoverageSource, tt.old, tt.replacement, 1))
			if got := Scan(s); len(got.SecurityPaths) != 0 || len(got.Findings) != 0 {
				t.Fatalf("reported a route after losing the original selector: %+v", got)
			}
		})
	}
}
