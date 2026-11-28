package audit

import (
	"strings"
	"testing"
)

func TestR86GuardedSignatureDismissalRechecksSource(t *testing.T) {
	const policy = `{"protected_methods":{"updateDisplay":"editorGuard"}}`
	const header = `func (d *Panel) updateDisplay() protogo.Response {`
	const source = `package example
import (
    sdk "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
    "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
)
type Panel struct{}
func editorGuard() error {
    caller, err := sdk.Instance.GetSenderAddr()
    if err != nil { return err }
    if caller != "staff" { return errors.New("editor required") }
    return nil
}
` + header + `
    if err := editorGuard(); err != nil { return sdk.Error(err.Error()) }
    return sdk.Success(nil)
}
`
	tests := []struct {
		name, source, premise, extra string
		proven                       bool
	}{
		{"existing first guard", source, "staff", "", true},
		{"different declared subject", source, "STAFF", "", false},
		{"distinct claim", source, "staff", " Also verify the administrator source.", false},
		{"later guard", strings.Replace(source, "    if err := editorGuard()", "    _ = 1\n    if err := editorGuard()", 1), "staff", "", false},
		{"unsupported checker", strings.Replace(source, "if caller !=", "if caller ==", 1), "staff", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, snapshot := testDetectionSnapshot(t, tc.source, policy, "v2.3.4")
			code := string(snapshot.Manifest.Files[0].Data)
			for _, file := range snapshot.Manifest.Files {
				if file.Path == "main.go" {
					code = string(file.Data)
				}
			}
			start := strings.Index(code, header)
			if start < 0 {
				t.Fatal("header missing from snapshot")
			}
			line := strings.Count(code[:start], "\n") + 1
			draft := ModelFinding{Category: "CM-G06", Evidence: Evidence{"main.go", start, start + len(header), line, line, header},
				Reason:        "The method `updateDisplay` does not check the caller's authorization before performing operations. The method should call `editorGuard` to verify the caller's identity before proceeding with any operations." + tc.extra,
				Preconditions: "The caller must be '" + tc.premise + "' to invoke the `updateDisplay` method.",
				Suggestion:    "Add a call to `editorGuard` before performing any operations in the `updateDisplay` method."}
			call := QualityCall{Stage: "discovery", Usage: Usage{Provider: "ollama-local"}, RawOutput: string(JSON(ModelOutput{Findings: []ModelFinding{draft}}))}
			rows := checkedDiscoveryDismissalsWithGuards(snapshot, call, 1, true, true)
			if !tc.proven {
				if len(rows) != 0 {
					t.Fatalf("distinct or unproven draft was dismissed: %+v", rows)
				}
				return
			}
			if len(rows) != 1 || rows[0].Check != declaredGuardAlreadyEnforced || rows[0].Draft != draft || rows[0].GuardedAuthority == nil {
				t.Fatalf("missing source proof for the original draft: %+v", rows)
			}
			proof := rows[0].GuardedAuthority
			if proof.Name != "editorGuard" || proof.Identity.Quote != "sdk.Instance.GetSenderAddr()" || proof.SDKInterfaceSHA == "" {
				t.Fatalf("wrong caller proof: %+v", proof)
			}
			for _, anchor := range []Evidence{proof.Call, proof.Identity, proof.ReadFailure, proof.Mismatch} {
				if err := ValidateEvidence(snapshot, anchor); err != nil {
					t.Fatal(err)
				}
			}
			report := Report{Mode: "audit", RulesetVersion: RuleVersion, EngineDigest: EngineDigest(),
				Quality: &QualityReport{Calls: []QualityCall{call}, DiscoveryDismissals: rows}}
			if err := validateDiscoveryDismissals(snapshot, report); err != nil {
				t.Fatal(err)
			}
			proof.Mismatch.Start++
			if validateDiscoveryDismissals(snapshot, report) == nil {
				t.Fatal("report accepted a modified authority span")
			}
			report.Quality.DiscoveryDismissals = nil
			if validateDiscoveryDismissals(snapshot, report) == nil {
				t.Fatal("current report accepted a removed source proof")
			}
			report.EngineDigest = "archived engine"
			if err := validateDiscoveryDismissals(snapshot, report); err != nil {
				t.Fatal(err)
			}
		})
	}
}
