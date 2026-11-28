package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixturePreCallState(t *testing.T, sum string, postWrite bool) (string, Snapshot) {
	t.Helper()
	source := strings.Replace(detectionFixture, "PLACE_GUARD", "", 1)
	const earlier = `if err := sdk.Instance.PutState("catalog", "record", previous); err != nil { return sdk.Error("save failed") }`
	source = strings.Replace(source, "sdk.Instance.CallContract", earlier+"\n\tsdk.Instance.CallContract", 1)
	if !postWrite {
		source = strings.Replace(source, `return save("record", previous)`, "return sdk.Success(nil)", 1)
	}
	dir, snapshot := testDetectionSnapshot(t, source, "", "v2.3.2")
	if sum == "" {
		return dir, snapshot
	}
	err := os.WriteFile(filepath.Join(dir, "go.sum"), []byte(storeRoleSDK+" v2.3.2 "+sum+"\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err = SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir, snapshot
}

func TestR09PreCallVisibilityEvidence(t *testing.T) {
	for _, tt := range []struct {
		name, sum, visibility string
		post                  bool
	}{
		{"pinned-before-and-after", storeRoleSDKSum, reentryVisibilityBuffered, true},
		{"pinned-before-only", storeRoleSDKSum, reentryVisibilityBuffered, false},
		{"unversioned-before-only", "", "", false},
		{"bad-checksum", "h1:no-match", reentryVisibilityUnverified, true},
		{"missing-checksum", "", reentryVisibilityUnverified, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, s := fixturePreCallState(t, tt.sum, tt.post)
			rows := Scan(s).SecurityPaths
			if tt.visibility == "" {
				if len(rows) != 0 {
					t.Fatal("before-only candidate would assume an unverified buffering model")
				}
				return
			}
			if len(rows) != 1 || rows[0].Status != "RUNTIME_REACHABILITY_UNRESOLVED" {
				t.Fatalf("wrong source scope: %+v", rows)
			}
			row := rows[0]
			proof := row.ReentryState
			if proof == nil || proof.Visibility != tt.visibility || proof.PostCallWrite != tt.post || proof.PreCallWrites != 1 ||
				(proof.RuntimeProfileSHA == reentryProfilePin) != (tt.visibility == reentryVisibilityBuffered) {
				t.Fatalf("wrong runtime binding: %+v", proof)
			}
			n := 3
			if tt.post {
				n++
			}
			if len(row.Effects) != n || !strings.Contains(row.Effects[0].Quote, "GetState") ||
				!strings.Contains(row.Effects[1].Quote, "PutState") || !strings.Contains(row.Effects[2].Quote, "CallContract") {
				t.Fatalf("wrong evidence order: %+v", row.Effects)
			}
		})
	}
}

func TestR09PreCallVisibilitySurvivesReviewAndRevalidates(t *testing.T) {
	dir, s := fixturePreCallState(t, storeRoleSDKSum, true)
	store := Store{Root: t.TempDir()}
	calls := 0
	caller := func(_ context.Context, _ ModelConfig, prompt string, data, out interface{}) (Usage, error) {
		calls++
		switch result := out.(type) {
		case *ModelOutput:
			result.Findings = []ModelFinding{}
		case *ReviewOutput:
			if !strings.Contains(prompt, reentryStateReviewContract) || !strings.Contains(string(JSON(data)), reentryProfilePin) {
				t.Fatal("review lost the conditional evidence")
			}
			result.Decisions = []ReviewDecision{{ID: "candidate-0001", Disposition: "withdraw", Basis: "运行时与嵌套路径未验证"}}
		}
		return Usage{Requests: 1, InputTokens: 1, OutputTokens: 1, CostKnownUSD: true}, nil
	}
	report, err := runUnified(context.Background(), store, Request{Path: dir, Project: "write visibility", Mode: "audit", Model: qualityTestConfig()}, caller)
	if err != nil || calls != 2 || len(report.Findings) != 1 || len(report.Quality.Candidates) != 1 ||
		report.Quality.Candidates[0].Disposition != "unresolved" || report.Quality.SourceExecuted {
		t.Fatalf("conditional report lost: calls=%d err=%v", calls, err)
	}
	if _, _, err = store.Load(report.ID); err != nil {
		t.Fatal(err)
	}
	report.Quality.SecurityPaths[0].ReentryState.RuntimeProfileSHA = strings.Repeat("a", 64)
	if err := validateReportEffectScopes(s, report); err == nil {
		t.Fatal("tampered runtime source profile was accepted")
	}
}

func TestR15SDK240RequiresPinnedModuleForSecurityEvidence(t *testing.T) {
	dir, _ := fixturePreCallState(t, "", false)
	const mod = "module example\ngo 1.18\nrequire " + storeRoleSDK + " v2.4.0\n"
	const sums = storeRoleSDK + " v2.4.0 " + sdkModule240Sum + "\n" + storeRoleSDK + " v2.4.0/go.mod " + sdkGoMod240Sum + "\n"
	if err := os.WriteFile(filepath.Join(dir, "audit-policy.json"), []byte(`{"protected_methods":{"refresh":"requireWriter"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, module, checksum string
		wantProfile            bool
	}{
		{"published-module", mod, sums, true},
		{"changed-module-checksum", mod, strings.Replace(sums, sdkModule240Sum, "h1:different", 1), false},
		{"missing-go-mod-checksum", mod, strings.SplitN(sums, "\n", 2)[0] + "\n", false},
		{"module-replacement", mod + "replace " + storeRoleSDK + " => ./fork\n", sums, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for name, content := range map[string]string{"go.mod": tt.module, "go.sum": tt.checksum} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			s, err := SnapshotDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			var reentry, permission *SecurityPath
			rows := Scan(s).SecurityPaths
			for i := range rows {
				row := &rows[i]
				if row.Category == "CM-G07" {
					reentry = row
				}
				if row.Category == "CM-G06" && row.Status == "DECLARED_GUARD_NOT_ENFORCED" {
					permission = row
				}
			}
			if permission == nil || (permission.SDKInterfaceSHA == sdkInterface240SHA) != tt.wantProfile {
				t.Fatalf("unexpected permission evidence: %+v", permission)
			}
			if !tt.wantProfile {
				if reentry != nil {
					t.Fatalf("unsupported source profile used: %+v", reentry)
				}
				return
			}
			if reentry == nil || reentry.Status != "RUNTIME_REACHABILITY_UNRESOLVED" || reentry.SDKInterfaceSHA != sdkInterface240SHA {
				t.Fatalf("unexpected reentry scope: %+v", reentry)
			}
			want := ReentryStateObservation{PreCallWrites: 1, Visibility: reentryVisibilityBuffered240, SDKModuleSum: sdkModule240Sum, RuntimeProfileSHA: reentryProfile240Pin}
			if reentry.ReentryState == nil || *reentry.ReentryState != want {
				t.Fatalf("unexpected source profile: %+v", reentry.ReentryState)
			}
			for _, row := range scan(s, legacyDetectionRulesR09).SecurityPaths {
				if row.Category == "CM-G07" {
					t.Fatal("historical ruleset incorporated new SDK profile")
				}
			}
		})
	}
}

func TestR16SDK2310KeyOnlyProfile(t *testing.T) {
	const goMod = "module example\ngo 1.18\nrequire " + storeRoleSDK + " v2.3.10\n"
	const goSum = storeRoleSDK + " v2.3.10 " + sdkModule2310Sum + "\n" + storeRoleSDK + " v2.3.10/go.mod " + sdkGoMod2310Sum + "\n"
	dir, _ := fixturePreCallState(t, "", false)
	mainPath := filepath.Join(dir, "main.go")
	raw, err := os.ReadFile(mainPath)
	if err != nil {
		t.Fatal(err)
	}
	source := strings.NewReplacer(
		`GetState("catalog", "record")`, `GetStateFromKey("record")`,
		`PutState("catalog", "record", previous)`, `PutStateFromKey("record", previous)`,
	).Replace(string(raw))
	for _, tt := range []struct {
		name, source, sum string
		want              bool
	}{
		{"verified", source, goSum, true},
		{"different-keys", strings.Replace(source, `PutStateFromKey("record"`, `PutStateFromKey("other"`, 1), goSum, false},
		{"unverified-module-file", source, strings.Replace(goSum, sdkGoMod2310Sum, "h1:different", 1), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for name, content := range map[string]string{"main.go": tt.source, "go.mod": goMod, "go.sum": tt.sum} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			s, err := SnapshotDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			rows := Scan(s).SecurityPaths
			if !tt.want {
				if len(rows) != 0 {
					t.Fatalf("unexpected source candidate: %+v", rows)
				}
				return
			}
			if len(rows) != 1 || rows[0].SDKVersion != "v2.3.10" || rows[0].SDKInterfaceSHA != sdkInterface240SHA ||
				rows[0].Status != "RUNTIME_REACHABILITY_UNRESOLVED" {
				t.Fatalf("missing source binding: %+v", rows)
			}
			want := ReentryStateObservation{PreCallWrites: 1, Visibility: reentryVisibilityBuffered2310,
				SDKModuleSum: sdkModule2310Sum, RuntimeProfileSHA: reentryProfile2310Pin}
			if got := rows[0].ReentryState; got == nil || *got != want {
				t.Fatalf("incorrect profile: %+v", got)
			}
			if len(rows[0].Effects) != 3 || !strings.Contains(rows[0].Effects[1].Quote, "PutStateFromKey") {
				t.Fatalf("incorrect evidence: %+v", rows[0].Effects)
			}
			if len(scan(s, legacyDetectionRulesR15).SecurityPaths) != 0 || packageSDKInterfaceForRules(s, legacyDetectionRulesR15) != nil {
				t.Fatal("R15 unexpectedly inherited an R16 SDK profile")
			}
		})
	}
}
