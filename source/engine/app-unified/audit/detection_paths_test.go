package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These fixtures are parsed as source. They contain no runtime harness or
// callback contract.
const detectionFixture = `package example
import (
	sdk "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
)
type Catalog struct{}
func (c *Catalog) InvokeContract(method string) protogo.Response {
	switch method {
	case "refresh": return c.refresh()
	default: return sdk.Error("unknown method")
	}
}
func (c *Catalog) refresh() protogo.Response {
	PLACE_GUARD
	previous, err := sdk.Instance.GetState("catalog", "record")
	if err != nil { return sdk.Error("read failed") }
	sdk.Instance.CallContract("catalog-metadata", "read", nil)
	return save("record", previous)
}
func save(key, text string) protogo.Response {
	if err := sdk.Instance.PutState("catalog", key, text); err != nil { return sdk.Error("save failed") }
	return sdk.Success(nil)
}
func requireWriter() error {
	address, err := sdk.Instance.GetSenderAddr()
	if err != nil { return err }
	if address != "catalog-owner" { return errors.New("restricted") }
	return nil
}
`

func testDetectionSnapshot(t *testing.T, source, policy, version string) (string, Snapshot) {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"main.go": strings.Replace(source, "import (", "import (\n\t\"errors\"", 1),
		"go.mod":  "module example\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 " + version + "\n",
	}
	if policy != "" {
		files["audit-policy.json"] = policy
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir, s
}

func TestEntryBoundSecurityPaths(t *testing.T) {
	const policy = `{"protected_methods":{"refresh":"requireWriter"}}`
	guarded := strings.Replace(detectionFixture, "PLACE_GUARD",
		`if err := requireWriter(); err != nil { return sdk.Error("restricted") }`, 1)
	tests := []struct {
		name, source, policy string
		wantOrder, wantGuard bool
	}{
		{"checked-delegation", guarded, policy, true, false},
		{"different-field", strings.Replace(guarded, `save("record", previous)`, `save("derived", previous)`, 1), policy, false, false},
		{"same-captured-field", strings.NewReplacer(
			"previous, err :=", "args := sdk.Instance.GetArgs()\n\tkey := string(args[\"record\"])\n\tprevious, err :=",
			`GetState("catalog", "record")`, `GetState("catalog", key)`,
			`save("record", previous)`, `save(key, previous)`).Replace(guarded), policy, true, false},
		{"not-dispatched", strings.Replace(guarded, `case "refresh": return c.refresh()`, ``, 1), policy, false, false},
		{"returns-before-call", strings.Replace(guarded, "sdk.Instance.CallContract", "return sdk.Success(nil)\n\tsdk.Instance.CallContract", 1), policy, false, false},
		{"checked-cross-contract-response", strings.Replace(guarded,
			`sdk.Instance.CallContract("catalog-metadata", "read", nil)`,
			"result := sdk.Instance.CallContract(\"catalog-metadata\", \"read\", nil)\n\tif result.Status != sdk.OK { return result }", 1),
			policy, true, false},
		{"prior-unrelated-write", strings.Replace(guarded, "sdk.Instance.CallContract",
			"if err := sdk.Instance.PutState(\"catalog\", \"observed\", \"yes\"); err != nil { return sdk.Error(\"save failed\") }\n\tsdk.Instance.CallContract", 1),
			policy, true, false},
		{"same-field-write-before-call", strings.Replace(guarded, "sdk.Instance.CallContract",
			"if err := sdk.Instance.PutState(\"catalog\", \"record\", previous); err != nil { return sdk.Error(\"save failed\") }\n\tsdk.Instance.CallContract", 1),
			policy, true, false},
		{"discarded-declared-guard", strings.Replace(detectionFixture, "PLACE_GUARD", "_ = requireWriter()", 1), policy, true, true},
		{"public-policy-unspecified", strings.Replace(detectionFixture, "PLACE_GUARD", "", 1), "", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, s := testDetectionSnapshot(t, tt.source, tt.policy, "v2.3.4")
			result := Scan(s)
			if len(result.Diagnostics) > 0 {
				t.Fatal(result.Diagnostics)
			}
			order, guard := false, false
			for _, row := range result.SecurityPaths {
				found := false
				for _, finding := range result.Findings {
					found = found || row.FindingID == finding.ID && row.Category == finding.Category
				}
				if !found || row.Entry != "refresh" || len(row.Route) != 2 {
					t.Fatalf("unbound source route: %+v", row)
				}
				for _, link := range append(append([]Evidence{}, row.Route...), row.Effects...) {
					if err := ValidateEvidence(s, link); err != nil {
						t.Fatal(err)
					}
				}
				if row.Category == "CM-G07" {
					n := 3
					if tt.name == "same-field-write-before-call" {
						n++
						if row.ReentryState == nil || row.ReentryState.Visibility != reentryVisibilityUnverified || !row.ReentryState.PostCallWrite {
							t.Fatalf("earlier write incorrectly treated as proof: %+v", row)
						}
					}
					order = row.Status == "RUNTIME_REACHABILITY_UNRESOLVED" && len(row.Effects) == n && row.SDKVersion == "v2.3.4"
				}
				if row.Category == "CM-G06" {
					guard = row.Status == "DECLARED_GUARD_NOT_ENFORCED"
				}
			}
			if order != tt.wantOrder || guard != tt.wantGuard {
				t.Fatalf("cross-contract order=%t guard=%t; paths=%+v", order, guard, result.SecurityPaths)
			}
		})
	}
}

func TestSecurityPathsSDKVersionBinding(t *testing.T) {
	code := strings.Replace(detectionFixture, "PLACE_GUARD", "", 1)
	_, supported := testDetectionSnapshot(t, code, "", "v2.3.3")
	rows := Scan(supported).SecurityPaths
	if len(rows) != 1 || rows[0].SDKVersion != "v2.3.3" || len(rows[0].SDKInterfaceSHA) != 64 {
		t.Fatal("v2.3.3 source path did not bind the matching interface")
	}
	_, unsupported := testDetectionSnapshot(t, code, "", "v2.3.0")
	if len(Scan(unsupported).SecurityPaths) > 0 {
		t.Fatal("unverified SDK version was accepted")
	}
}

func TestSecurityPathsBindNamedObjectAndRoleGuards(t *testing.T) {
	const policy = `{"protected_methods":{"refresh":"requireWriter"}}`
	prefix := strings.Split(detectionFixture, "func requireWriter()")[0]
	prefix = strings.Replace(prefix, "PLACE_GUARD",
		`if err := requireWriter("record"); err != nil { return sdk.Error("restricted") }`, 1)
	const ownerGuard = `func requireWriter(resource string) error {
		address, err := sdk.Instance.GetSenderAddr()
		if err != nil { return err }
		owner, err := sdk.Instance.GetState("owners", resource)
		if err != nil { return err }
		if address != owner { return errors.New("restricted") }
		return nil
	}`
	const roleGuard = `func requireWriter(resource string) error {
		address, err := sdk.Instance.GetSenderAddr()
		if err != nil { return err }
		role, err := sdk.Instance.GetState("roles", address)
		if err != nil { return err }
		if role != "editor" { return errors.New("restricted") }
		return nil
	}`
	cases := []struct{ name, source, version, status, kind, scope string }{
		{"same-object", prefix + ownerGuard, "v2.3.4", "AUTHORITY_BOUND_TO_WRITE",
			"SDK_CALLER_EQUALS_OBJECT_OWNER", "TRANSACTION_ORIGIN_ADDRESS"},
		{"different-object", strings.Replace(prefix, `requireWriter("record")`, `requireWriter("other")`, 1) + ownerGuard,
			"v2.3.4", "DECLARED_OWNER_SCOPE_REVIEW", "SDK_CALLER_EQUALS_OBJECT_OWNER", "TRANSACTION_ORIGIN_ADDRESS"},
		{"caller-keyed-role", prefix + roleGuard, "v2.3.4", "AUTHORITY_BOUND_TO_WRITE",
			"SDK_CALLER_KEYED_LEDGER_ROLE", "TRANSACTION_ORIGIN_ADDRESS"},
		{"origin-address", prefix + strings.Replace(ownerGuard, "GetSenderAddr", "Origin", 1), "v2.3.3",
			"AUTHORITY_BOUND_TO_WRITE", "SDK_CALLER_EQUALS_OBJECT_OWNER", "TRANSACTION_ORIGIN_ADDRESS"},
		{"immediate-caller", prefix + strings.Replace(roleGuard, "GetSenderAddr", "Sender", 1), "v2.3.4",
			"AUTHORITY_BOUND_TO_WRITE", "SDK_CALLER_KEYED_LEDGER_ROLE", "IMMEDIATE_CALLER_ADDRESS"},
		{"transaction-public-key", prefix + strings.Replace(roleGuard, "GetSenderAddr", "GetSenderPk", 1), "v2.3.4",
			"AUTHORITY_BOUND_TO_WRITE", "SDK_CALLER_KEYED_LEDGER_ROLE", "TRANSACTION_SENDER_PUBLIC_KEY"},
		{"unavailable-sdk-reference", prefix + strings.Replace(ownerGuard, "GetSenderAddr", "Sender", 1), "v2.3.0", "", "", ""},
		{"unchecked-state-read", prefix + strings.Replace(ownerGuard, "if err != nil { return err }\n\t\tif address", "if address", 1),
			"v2.3.4", "", "", ""},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			_, snapshot := testDetectionSnapshot(t, tt.source, policy, tt.version)
			scan := Scan(snapshot)
			rowStatus, rowKind, scope := "", "", ""
			for _, row := range scan.SecurityPaths {
				if len(row.Authorities) == 0 {
					continue
				}
				rowStatus, rowKind = row.Status, row.Authorities[0].Kind
				scope = row.Authorities[0].IdentityScope
				if row.SDKVersion != tt.version || len(row.SDKInterfaceSHA) != 64 {
					t.Fatal("authority path lacks a matching SDK reference")
				}
				for _, a := range row.Authorities {
					if !strings.HasSuffix(a.Identity.Quote, "."+a.IdentityMethod+"()") {
						t.Fatalf("identity method does not match SDK call: %+v", a)
					}
					for _, link := range []Evidence{a.Identity, a.Authority, a.Decision} {
						if err := ValidateEvidence(snapshot, link); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
			if rowStatus != tt.status || rowKind != tt.kind || scope != tt.scope {
				t.Fatalf("unexpected authorization %q / %q / %q", rowStatus, rowKind, scope)
			}
		})
	}
}

func TestSecurityPathsStaySourceBoundThroughAgentReview(t *testing.T) {
	dir, s := testDetectionSnapshot(t, strings.Replace(detectionFixture, "PLACE_GUARD", "", 1), "", "v2.3.4")
	scan := Scan(s)
	if len(scan.Findings) != 1 || len(scan.SecurityPaths) != 1 {
		t.Fatal(scan.Findings, scan.SecurityPaths)
	}
	finding := scan.Findings[0]
	calls := 0
	caller := func(_ context.Context, _ ModelConfig, prompt string, input, output interface{}) (Usage, error) {
		calls++
		switch out := output.(type) {
		case *ModelOutput:
			out.Findings = []ModelFinding{{Category: "CM-G07", Evidence: finding.Evidence, Reason: "unbound model finding"}}
		case *ReviewOutput:
			if !strings.Contains(prompt, securityPathReviewContract) || !strings.Contains(string(JSON(input)), "host_security_paths") {
				t.Fatal("host security path was omitted from the review")
			}
			out.Decisions = []ReviewDecision{{ID: "candidate-0001", Disposition: "accept", Basis: "model accepted the source observation"}}
		default:
			return Usage{}, errors.New("unexpected model response schema")
		}
		return Usage{Requests: 1}, nil
	}
	report, err := runUnified(context.Background(), Store{Root: t.TempDir()},
		Request{Path: dir, Project: "security-path-review", Mode: "audit", Model: qualityTestConfig()}, caller)
	if err != nil || calls != 2 || report.Quality == nil || len(report.Findings) != 1 ||
		len(report.Quality.Candidates) != 1 || len(report.Quality.RejectedModel) != 1 {
		t.Fatalf("unexpected report or model activity: %v / %d / %v", err, calls, report.Diagnostics)
	}
	candidate := report.Quality.Candidates[0]
	if candidate.Disposition != "unresolved" || candidate.Proposal == nil || candidate.Proposal.Disposition != "accept" ||
		report.Findings[0].ID != finding.ID || report.Findings[0].Reason != finding.Reason ||
		report.Findings[0].Verification != "UNVERIFIED" || report.Quality.SourceExecuted {
		t.Fatal("model decision overrode the bounded source observation")
	}
}
