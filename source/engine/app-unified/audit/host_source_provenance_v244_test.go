package audit

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestV244FourHistoricalSourceMechanismsUseHostFactsNotModelAgreement(t *testing.T) {
	for _, row := range sourceFixtures242(t) {
		t.Run(row.ID, func(t *testing.T) {
			s := session242(t, filepath.Join("testdata/v242/cases", row.ID), false)
			s.q.LegacyHostSourceRepairForEvaluation = false
			if err := snapshotStage(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			s.r.Findings = []Finding{row.Finding}
			calls := 0
			s.caller = func(_ context.Context, _ ModelConfig, _ string, input interface{}, output interface{}) (Usage, error) {
				calls++
				id := input.(map[string]interface{})["candidates"].([]map[string]interface{})[0]["candidate_id"].(string)
				return Usage{Requests: 0, CostKnownUSD: true}, json.Unmarshal(JSON(ReviewOutput{Decisions: []ReviewDecision{{ID: id, Disposition: "accept", Basis: row.Decision.Basis, Claims: row.Decision.Claims, TransferClaims: row.Decision.TransferClaims}}}), output)
			}
			if err := reviewStage(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			if calls != 1 || len(s.r.Quality.Candidates) != 1 || s.r.Quality.Candidates[0].Disposition == "unresolved" || s.r.Quality.ReviewRepair != nil || s.r.Quality.HostSourceRepair244 == nil {
				t.Fatal("host facts were not isolated", calls)
			}
			c := s.r.Quality.Candidates[0]
			if c.SourceFields242.Actor != "HOST_VERIFIED_FIELD_REPAIR" || c.SourceFields242.RawDecisionSHA != "" || c.HostSourceDecision244 == nil || s.r.Quality.SourceExecuted || s.r.Quality.Semantics != "UNREVIEWED" || s.r.Quality.FixVerification != "NOT_TESTED" {
				t.Fatal("unearned MODEL agreement or patch approval")
			}
		})
	}
}

func TestV244HostReplayRegeneratesPrivateAndPersistedFieldText(t *testing.T) {
	row := capturedLoop244(t)
	dir, source := materializeRejectedSource223(t, row.capturedRejectedList223)
	base := row.Report.Quality.Candidates[0]
	checked, err := applyReview(source, []CandidateRecord{base}, row.Review, sdkReference(source))
	if err != nil {
		t.Fatal(err)
	}
	session := &unifiedSession{q: Request{Path: dir}, source: source, r: Report{Quality: &QualityReport{SDK: sdkReference(source)}}}
	valid := session.hostSourceRepair(context.Background(), []CandidateRecord{base}, row.Review, checked, row.Review)
	if len(valid) != 1 || valid[0].HostSourceDecision244 == nil {
		t.Fatal("missing host result")
	}
	expected := valid[0].SourceFields242.Fields["reason"].Text
	for _, variant := range []string{"private_text", "persisted_text", "forged_host_id", "stale_policy", "fake_withdraw"} {
		t.Run(variant, func(t *testing.T) {
			var previous []CandidateRecord
			if err := json.Unmarshal(JSON(valid), &previous); err != nil {
				t.Fatal(err)
			}
			c := &previous[0]
			switch variant {
			case "private_text":
				c.HostSourceDecision244.Patch.nativeFields242 = map[string]string{"reason": "FORGED_TEXT"}
			case "persisted_text":
				v := c.SourceFields242.Fields["reason"]
				v.Text = "FORGED_TEXT"
				c.SourceFields242.Fields["reason"] = v
			case "forged_host_id":
				c.HostSourceDecision244.Patch.SourceFields242[0].ID = "hf244_forged"
				c.SourceFields242.HostDecisionSHA244 = Hash(JSON(c.HostSourceDecision244))
			case "stale_policy":
				c.SourceFields242.PolicyDigest = "stale"
			case "fake_withdraw":
				c.HostSourceDecision244.Disposition = "withdraw"
				c.SourceFields242.HostDecisionSHA244 = Hash(JSON(c.HostSourceDecision244))
			}
			out, err := applyReviewPreservingHost244(source, []CandidateRecord{base}, row.Review, previous, sdkReference(source), true)
			if err != nil || len(out) != 1 {
				t.Fatal(err)
			}
			if variant == "private_text" || variant == "persisted_text" {
				if out[0].Disposition == "unresolved" || out[0].SourceFields242 == nil || out[0].SourceFields242.Fields["reason"].Text != expected || patchFinding(out[0].Draft, effectiveCandidateDecision244(out[0]).Patch).Reason != expected {
					t.Fatal("tampered text survived regeneration")
				}
			} else if out[0].Disposition != "unresolved" || out[0].HostSourceDecision244 != nil {
				t.Fatal("stale or forged decision preserved")
			}
		})
	}
}
