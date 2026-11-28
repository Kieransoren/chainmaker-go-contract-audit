package audit

import (
	"bytes"
	"testing"
)

func TestLegacyScopeSwitchOnlyDropsDeclaredEvaluationFields(t *testing.T) {
	_, snap := businessFixture(t, businessRead+businessMark+businessWrite)
	s := &unifiedSession{source: snap, r: Report{Quality: &QualityReport{SDK: sdkReference(snap), BusinessChecks: checkReplayRequirements(snap), HelperInspections: inspectReplayHelpers(snap)}}}
	normal := sourceInput(s)
	if _, ok := normal["business_review_obligations"]; !ok {
		t.Fatal("default obligations absent")
	}
	s.q.DisableScopedObligationsForEvaluation = true
	legacy := sourceInput(s)
	for _, field := range []string{"business_review_obligations", "business_helper_inspections", "transfer_review_obligations"} {
		delete(normal, field)
		if _, ok := legacy[field]; ok {
			t.Fatal("ablation leaked", field)
		}
	}
	if !bytes.Equal(JSON(normal), JSON(legacy)) {
		t.Fatal("ablation changed source, policy or facts")
	}
}
