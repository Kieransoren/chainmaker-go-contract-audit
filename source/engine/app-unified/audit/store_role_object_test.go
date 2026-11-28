package audit

import (
	"context"
	"strings"
	"testing"
)

func TestObjectRolePolicy(t *testing.T) {
	for _, row := range []struct {
		selector string
		ok       bool
	}{
		{"@storemap-role/v1 Sender catalog/publisher catalog/current", true},
		{"@storemap-role/v1 Origin catalog/publisher catalog/current", false},
		{"@storemap-role/v1 Sender catalog/publisher catalog/$note", false},
		{"@storemap-role/v2 Origin catalog/publisher catalog/$note", true},
		{"@storemap-role/v2 Sender catalog/publisher catalog/$note", true},
		{"@storemap-role/v2 GetArgs catalog/publisher catalog/$note", false},
		{"@storemap-role/v2 Origin catalog/publisher catalog/$", false},
		{"@storemap-role/v2 Origin catalog/publisher catalog/note", false},
	} {
		t.Run(row.selector, func(t *testing.T) {
			_, ok := parseStoreMapRole(row.selector)
			if ok != row.ok {
				t.Fatalf("got %v", ok)
			}
		})
	}
}

func TestObjectRoleArgumentEvidence(t *testing.T) {
	const selector = `{"protected_methods":{"publish":"@storemap-role/v2 Origin catalog/publisher catalog/$note"}}`
	role := strings.Replace(storeRoleGuardFixture, "sdk.Instance.Sender()", "sdk.Instance.Origin()", 1)
	makeSource := func(check, key string) string {
		text := strings.Replace(storeRoleFixture, "ROLE_CHECK", check, 1)
		return strings.Replace(text, `[]string{"current"}`, key, 1)
	}
	for _, item := range []struct{ name, text, status string }{
		{"origin", makeSource(role, `[]string{note}`), storeRolePathPresent},
		{"missing", makeSource("", `[]string{note}`), storeRolePathMissing},
		{"other-identity", makeSource(storeRoleGuardFixture, `[]string{note}`), ""},
		{"literal-selector", makeSource(role, `[]string{"$note"}`), ""},
		{"different-input", strings.Replace(makeSource(role, `[]string{note}`), `args["note"]`, `args["different"]`, 1), ""},
		{"forwarded-alias", strings.Replace(makeSource(role, `[]string{alias}`), "if err := state.Set", "alias := note; if err := state.Set", 1), storeRolePathPresent},
		{"overwritten", strings.Replace(makeSource(role, `[]string{note}`), "if err := state.Set", `note = "constant"; if err := state.Set`, 1), ""},
		{"guard-returns-success", strings.Replace(makeSource(role, `[]string{note}`), `return sdk.Error("restricted")`, `return sdk.Success(nil)`, 1), ""},
	} {
		t.Run(item.name, func(t *testing.T) {
			_, snap := storeRoleFixtureSource(t, item.text, selector, true)
			scan := Scan(snap)
			if item.status == "" {
				if len(scan.SecurityPaths) != 0 || scan.Coverage[5].Status != "NEEDS_SOURCE_REVIEW" {
					t.Fatalf("unexpected proof: %+v", scan.SecurityPaths)
				}
				return
			}
			if len(scan.SecurityPaths) != 1 || scan.SecurityPaths[0].Status != item.status {
				t.Fatalf("path differs: %+v %+v", scan.SecurityPaths, scan.Diagnostics)
			}
			path := scan.SecurityPaths[0]
			if path.StoreRole.ObjectInput == nil || path.StoreRole.ObjectInput.Quote != `args["note"]` {
				t.Fatalf("input: %#v", path.StoreRole)
			}
			if item.status == storeRolePathPresent && (len(path.Authorities) != 1 || path.Authorities[0].IdentityScope != "TRANSACTION_ORIGIN_ADDRESS") {
				t.Fatal("wrong authority scope")
			}
			if item.status == storeRolePathMissing && (len(scan.Findings) != 1 || !strings.Contains(scan.Findings[0].Suggestion, "Origin()")) {
				t.Fatal("advice lost policy identity")
			}
		})
	}
}

func TestObjectRoleFormalReadback(t *testing.T) {
	const selector = `{"protected_methods":{"publish":"@storemap-role/v2 Origin catalog/publisher catalog/$note"}}`
	guard := strings.Replace(storeRoleGuardFixture, ".Sender()", ".Origin()", 1)
	src := strings.Replace(strings.Replace(storeRoleFixture, "ROLE_CHECK", guard, 1), `[]string{"current"}`, `[]string{note}`, 1)
	dir, snap := storeRoleFixtureSource(t, src, selector, true)
	store := Store{Root: t.TempDir()}
	report, err := runUnified(context.Background(), store, Request{Path: dir, Project: "object-test", Mode: "audit", Model: ModelConfig{Kind: "off"}}, nil)
	if err != nil || len(report.Quality.SecurityPaths) != 1 {
		t.Fatalf("formal entry: %v", err)
	}
	if _, _, err = store.Load(report.ID); err != nil {
		t.Fatal(err)
	}
	report.Quality.SecurityPaths[0].StoreRole.ObjectInput.Quote = "different"
	if validateReportEffectScopes(snap, report) == nil {
		t.Fatal("tampered object source accepted")
	}
}
