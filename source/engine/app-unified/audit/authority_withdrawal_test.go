package audit

import (
	"strings"
	"testing"
)

// Only parse the existing development fixture. Never execute the input contract.
func TestAuthorityPathWithdrawal(t *testing.T) {
	const policy = `{"protected_methods":{"refresh":"requireWriter"}}`
	ownerCheck := `func requireWriter(resource string) error {
		address, err := sdk.Instance.GetSenderAddr()
		if err != nil { return err }
		owner, err := sdk.Instance.GetState("owners", resource)
		if err != nil { return err }
		if address != owner { return errors.New("restricted") }
		return nil
	}`
	delegated := strings.Split(detectionFixture, "func requireWriter()")[0] + ownerCheck
	guard := `if err := requireWriter("other"); err != nil { return sdk.Error("restricted") }`
	cases := []struct{ name, code, status string }{
		{"missing-declared-guard", strings.Replace(detectionFixture, "PLACE_GUARD", "", 1), "DECLARED_GUARD_NOT_ENFORCED"},
		{"different-object", strings.Replace(delegated, "PLACE_GUARD", guard, 1), "DECLARED_OWNER_SCOPE_REVIEW"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, s := testDetectionSnapshot(t, tc.code, policy, "v2.3.4")
			scan := Scan(s)
			s.storeRolePaths = scan.SecurityPaths
			var finding Finding
			for _, row := range scan.SecurityPaths {
				if row.Category != "CM-G06" || row.Status != tc.status {
					continue
				}
				for _, f := range scan.Findings {
					if f.ID == row.FindingID {
						finding = f
					}
				}
			}
			if finding.ID == "" {
				t.Fatal("fixture has no expected structured permission finding")
			}
			c := CandidateRecord{ID: "candidate-0001", Original: finding, Draft: finding}
			d := ReviewDecision{ID: c.ID, Disposition: "withdraw", Basis: "该入口执行了声明的鉴权，且验证了本次写入对象。"}
			result, err := applyReview(s, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
			if err != nil || len(result) != 1 || result[0].Proposal == nil || result[0].Proposal.Disposition != d.Disposition {
				t.Fatalf("unusable raw review: %v / %+v", err, result)
			}
			if result[0].Disposition != "unresolved" || !strings.Contains(strings.Join(result[0].Checks, ","), "AUTHORITY_WITHDRAWAL_REQUIRES_SOURCE_REVIEW") {
				t.Fatalf("source status %s, final decision %s, checks %v", tc.status, result[0].Disposition, result[0].Checks)
			}
			report := Report{EngineDigest: EngineDigest(), Findings: []Finding{finding},
				Quality: &QualityReport{Candidates: result, SecurityPaths: scan.SecurityPaths}}
			if !validAuthorityWithdrawals(report) {
				t.Fatal("properly retained result rejected")
			}
			report.Findings = nil
			if validAuthorityWithdrawals(report) {
				t.Fatal("readback accepted a dropped finding")
			}
			report.Findings = []Finding{finding}
			report.Findings[0].Suggestion = "different action"
			if validAuthorityWithdrawals(report) {
				t.Fatal("readback accepted substituted advice")
			}
			report.Findings = nil
			result[0].Checks, result[0].Disposition = nil, "withdraw"
			if validAuthorityWithdrawals(report) {
				t.Fatal("current engine accepted the old silent withdrawal")
			}
			report.EngineDigest = "earlier-engine"
			if !validAuthorityWithdrawals(report) {
				t.Fatal("a historical record was rescored on readback")
			}
			report.Quality.Candidates[0].Checks = []string{authorityWithdrawalCheck}
			if validAuthorityWithdrawals(report) {
				t.Fatal("an explicitly marked conflict was lost on readback")
			}
		})
	}
}

func TestAuthorityWithdrawalEvidenceBoundary(t *testing.T) {
	const policy = `{"protected_methods":{"refresh":"requireWriter"}}`
	_, source := testDetectionSnapshot(t, strings.Replace(detectionFixture, "PLACE_GUARD", "", 1), policy, "v2.3.4")
	result := Scan(source)
	var row SecurityPath
	var finding Finding
	for _, path := range result.SecurityPaths {
		if path.Status == "DECLARED_GUARD_NOT_ENFORCED" {
			row = path
		}
	}
	for _, f := range result.Findings {
		if f.ID == row.FindingID {
			finding = f
		}
	}
	if !hasAuthorityConflict([]SecurityPath{row}, finding) {
		t.Fatal("missing reference conflict")
	}
	mutations := map[string]func(*SecurityPath, *Finding){
		"checked-authority":     func(p *SecurityPath, _ *Finding) { p.Status = "AUTHORITY_BOUND_TO_WRITE" },
		"other-category":        func(p *SecurityPath, _ *Finding) { p.Category = "CM-G07" },
		"missing-interface":     func(p *SecurityPath, _ *Finding) { p.SDKInterfaceSHA = "" },
		"unbound-entry":         func(p *SecurityPath, _ *Finding) { p.Route = nil },
		"other-finding":         func(p *SecurityPath, _ *Finding) { p.FindingID = "different" },
		"other-effect":          func(p *SecurityPath, _ *Finding) { p.Effects = []Evidence{p.Route[0]} },
		"owner-without-binding": func(p *SecurityPath, _ *Finding) { p.Status = "DECLARED_OWNER_SCOPE_REVIEW"; p.Authorities = nil },
		"model-only":            func(_ *SecurityPath, f *Finding) { f.Origin = "LLM" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			p, f := row, finding
			mutate(&p, &f)
			if hasAuthorityConflict([]SecurityPath{p}, f) {
				t.Fatal("unrelated evidence retained a finding")
			}
		})
	}
}
