package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const storeRoleFixture = `package catalog
import (
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
	"chainmaker.org/chainmaker/common/v2/crypto"
)
type Catalog struct{}
const stores = "catalog"
func (c *Catalog) InvokeContract(method string) protogo.Response {
	args := sdk.Instance.GetArgs()
	if len(method) == 0 { return sdk.Error("method required") }
	switch method {
	case "publish":
		note := string(args["note"])
		if len(note) == 0 { return sdk.Error("note required") }
		return c.save(note)
	default: return sdk.Error("unknown")
	}
}
func (c *Catalog) save(note string) protogo.Response {
	state, err := sdk.NewStoreMap(stores, 1, crypto.HASH_TYPE_SHA256)
	if err != nil { return sdk.Error(err.Error()) }
	ROLE_CHECK
	if err := state.Set([]string{"current"}, []byte(note)); err != nil { return sdk.Error(err.Error()) }
	return sdk.Success(nil)
}`

const storeRoleGuardFixture = `caller, err := sdk.Instance.Sender()
	if err != nil { return sdk.Error(err.Error()) }
	owner, err := state.Get([]string{"publisher"})
	if err != nil { return sdk.Error(err.Error()) }
	if caller != string(owner) { return sdk.Error("restricted") }`

const storeRoleFixturePolicy = `{"protected_methods":{"publish":"@storemap-role/v1 Sender catalog/publisher catalog/current"}}`

func storeRoleFixtureSource(t *testing.T, source, policy string, pinned bool) (string, Snapshot) {
	t.Helper()
	dir := t.TempDir()
	sum := storeRoleSDKSum
	if !pinned {
		sum = "h1:other"
	}
	for name, text := range map[string]string{
		"main.go": source, "audit-policy.json": policy,
		"go.mod": "module catalog\ngo 1.18\nrequire " + storeRoleSDK + " v2.3.2\n",
		"go.sum": storeRoleSDK + " v2.3.2 " + sum + "\n",
	} {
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

func TestR08StoreMapRolePermissions(t *testing.T) {
	guarded := strings.Replace(storeRoleFixture, "ROLE_CHECK", storeRoleGuardFixture, 1)
	missing := strings.Replace(storeRoleFixture, "ROLE_CHECK", "", 1)
	for _, tt := range []struct {
		name, source, status string
		pinned               bool
	}{
		{"checked-role", guarded, storeRolePathPresent, true},
		{"scoped-absent-role", missing, storeRolePathMissing, true},
		{"unsupported-checksum", guarded, "", false},
		{"unknown-role-error", strings.Replace(guarded, `if err != nil { return sdk.Error(err.Error()) }
	if caller !=`, "if caller !=", 1), "", true},
		{"wrong-identity", strings.Replace(guarded, ".Sender()", ".Origin()", 1), "", true},
		{"wrong-role-key", strings.Replace(guarded, `{"publisher"}`, `{"unrelated"}`, 1), "", true},
		{"wrong-polarity", strings.Replace(guarded, "caller !=", "caller ==", 1), "", true},
		{"prior-unknown-call", strings.Replace(guarded, "caller, err", "verify(note)\n\tcaller, err", 1), "", true},
		{"wrong-write", strings.Replace(missing, `{"current"}`, `{"unrelated"}`, 1), "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, source := storeRoleFixtureSource(t, tt.source, storeRoleFixturePolicy, tt.pinned)
			got := Scan(source)
			if tt.status == "" {
				if len(got.SecurityPaths) != 0 || got.Coverage[5].Status != "NEEDS_SOURCE_REVIEW" {
					t.Fatalf("unproven source promoted: %+v", got.SecurityPaths)
				}
				return
			}
			if len(got.SecurityPaths) != 1 || got.SecurityPaths[0].Status != tt.status {
				t.Fatalf("wrong bound path: %+v %+v", got.SecurityPaths, got.Diagnostics)
			}
			row := got.SecurityPaths[0]
			if row.StoreRole.SDKModuleSum != storeRoleSDKSum || row.StoreRole.SDKSourceSHA != Hash(storeMapSDK232) || row.Entry != "publish" ||
				len(row.Route) != 2 || !strings.Contains(row.Effects[0].Quote, "state.Set") {
				t.Fatalf("lost source or SDK binding: %+v", row)
			}
			if tt.status == storeRolePathPresent {
				if len(row.Authorities) != 1 || row.Authorities[0].IdentityMethod != "Sender" ||
					row.StoreRole.RoleConstructor == nil || row.FindingID != "" {
					t.Fatalf("lost authority source binding: %+v", row)
				}
			} else if row.FindingID == "" {
				t.Fatal("missing source candidate")
			}
		})
	}
}

func TestR08StoreMapRoleProofIsRevalidated(t *testing.T) {
	guarded := strings.Replace(storeRoleFixture, "ROLE_CHECK", storeRoleGuardFixture, 1)
	dir, source := storeRoleFixtureSource(t, guarded, storeRoleFixturePolicy, true)
	store := Store{Root: t.TempDir()}
	result, err := runUnified(context.Background(), store, Request{Path: dir, Project: "store-role", Mode: "audit", Model: ModelConfig{Kind: "off"}}, nil)
	if err != nil || len(result.Quality.SecurityPaths) != 1 {
		t.Fatalf("formal role scan failed: %v", err)
	}
	if _, _, err = store.Load(result.ID); err != nil {
		t.Fatal(err)
	}
	result.Quality.SecurityPaths[0].StoreRole.Scope = "modified"
	if err = validateReportEffectScopes(source, result); err == nil {
		t.Fatal("tampered role proof accepted")
	}
}

func TestR08StoreMapRoleRejectsUnsupportedModelClaim(t *testing.T) {
	guarded := strings.Replace(storeRoleFixture, "ROLE_CHECK", storeRoleGuardFixture, 1)
	dir, _ := storeRoleFixtureSource(t, guarded, storeRoleFixturePolicy, true)
	calls := 0
	caller := func(_ context.Context, _ ModelConfig, _ string, in, out interface{}) (Usage, error) {
		calls++
		data := in.(map[string]interface{})
		if data["storemap_role_policies"] == nil {
			t.Fatal("role interpretation missing")
		}
		switch v := out.(type) {
		case *ModelOutput:
			for _, e := range data["source_lines"].([]Evidence) {
				if strings.Contains(e.Quote, "state.Set") {
					v.Findings = []ModelFinding{{Category: "CM-G06", Evidence: e, Reason: "权限待核查", Preconditions: "声明了角色", Suggestion: "核对写入前角色条件"}}
				}
			}
		case *ReviewOutput:
			items := data["candidates"].([]map[string]interface{})
			if len(items) != 1 || items[0]["host_security_paths"] == nil {
				t.Fatal("review did not receive its bound authority evidence")
			}
			v.Decisions = []ReviewDecision{{ID: "candidate-0001", Disposition: "accept", Basis: "源码角色条件需要核对"}}
		}
		return Usage{Requests: 1, InputTokens: 1, OutputTokens: 1, CostKnownUSD: true}, nil
	}
	report, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "store-role-model", Mode: "audit", Model: qualityTestConfig()}, caller)
	if err != nil || calls != 2 || len(report.Quality.Candidates) != 1 {
		t.Fatalf("expected full review, calls=%d, err=%v", calls, err)
	}
	c := report.Quality.Candidates[0]
	if c.Disposition != "unresolved" || !strings.Contains(strings.Join(c.Checks, ","), "STOREMAP_ROLE_ENFORCED_ON_CITED_EFFECT") {
		t.Fatalf("unsupported role claim was not gated: %+v", c)
	}
}

func TestR21StoreMapRoleBindsSourcePreconditions(t *testing.T) {
	const extra = `raw, err := state.Get([]string{"previous"})
	if err != nil { return sdk.Error(err.Error()) }
	amount, ok := safemath.ParseSafeUint256(string(raw))
	if !ok { return sdk.Error("invalid amount") }
	sum, ok := safemath.SafeAdd(amount, amount)
	if !ok { return sdk.Error("invalid addition") }`
	source := strings.Replace(storeRoleFixture, "ROLE_CHECK", extra, 1)
	source = strings.Replace(source, "import (", "import (\n\t\""+storeRoleUtilities+"/safemath\"", 1)
	source = strings.Replace(source, "[]byte(note)", "[]byte(sum.ToString())", 1)
	dir, _ := storeRoleFixtureSource(t, source, storeRoleFixturePolicy, true)
	for file, contents := range map[string]string{
		"go.mod": "module catalog\ngo 1.18\nrequire (\n" + storeRoleSDK + " v2.3.2\n" + storeRoleUtilities + " " + storeRoleUtilityVersion + "\n)\n",
		"go.sum": storeRoleSDK + " v2.3.2 " + storeRoleSDKSum + "\n" + storeRoleUtilities + " " + storeRoleUtilityVersion + " " + storeRoleUtilitySum + "\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	store := Store{Root: t.TempDir()}
	report, err := runUnified(context.Background(), store, Request{Path: dir, Project: "store-role-preconditions", Mode: "audit", Model: ModelConfig{Kind: "off"}}, nil)
	if err != nil || report.Quality == nil || len(report.Quality.SecurityPaths) != 1 || len(report.Findings) != 1 {
		t.Fatalf("formal audit lost the policy-scoped finding: %v %+v", err, report.Quality)
	}
	if _, _, err := store.Load(report.ID); err != nil {
		t.Fatal(err)
	}
	wants := []string{"StoreMap.Get 读取成功（main.go 第 25 行）", "ParseSafeUint256 解析成功（main.go 第 27 行）", "SafeAdd 受检加法成功（main.go 第 29 行）"}
	text := report.Findings[0].Preconditions
	for _, want := range wants {
		_, rest, found := strings.Cut(text, want)
		if !found {
			t.Fatalf("source conditions not bound in execution order, missing %q in %q", want, report.Findings[0].Preconditions)
		}
		text = rest
	}
	snapshot, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if previous := scan(snapshot, legacyDetectionRulesR19).Findings; len(previous) != 1 || strings.Contains(previous[0].Preconditions, "SafeAdd") {
		t.Fatalf("unexpected reinterpretation of the historical ruleset: %+v", previous)
	}
	report.Findings[0].Preconditions = strings.ReplaceAll(report.Findings[0].Preconditions, wants[1], "校验通过")
	if validSecurityPathProjection(snapshot, report, true) {
		t.Fatal("report validation accepted a removed source prerequisite")
	}
}
