package audit

import (
	"strings"
	"testing"
)

func TestR85ConditionalAdviceAcknowledgesExistingFailureReturn(t *testing.T) {
	const external = `sdk.Instance.CallContract("catalog-metadata", "read", nil)`
	fixture := strings.Replace(detectionFixture, "PLACE_GUARD", "", 1)
	fixture = strings.Replace(fixture, external, "result := "+external+"\n\tif result.Status != sdk.OK { return result }", 1)
	_, snapshot := testDetectionSnapshot(t, fixture, "", "v2.3.4")
	report := repairReportFor(t, snapshot, "CM-G07")
	attachSourceRepairs(snapshot, &report)
	finding := report.Findings[0]
	binding := finding.SourceRepair
	if binding == nil || binding.Kind != responseAwareConditionalRepair || binding.ResponseFailureGuard == nil ||
		binding.ResponseFailureGuard.Quote != `if result.Status != sdk.OK { return result }` ||
		!strings.Contains(finding.Suggestion, "保留第") || strings.Contains(finding.Suggestion, "应在失败时") {
		t.Fatalf("existing response guard was treated as missing: %+v", finding)
	}
	if err := validateSourceRepairs(snapshot, report); err != nil {
		t.Fatal(err)
	}
	binding.ResponseFailureGuard = nil
	if err := validateSourceRepairs(snapshot, report); err == nil {
		t.Fatal("removed response evidence was accepted")
	}

	archived := repairReportFor(t, snapshot, "CM-G07")
	archived.EngineDigest = "an archived engine digest"
	attachSourceRepairs(snapshot, &archived)
	if got := archived.Findings[0].SourceRepair; got.Kind != conditionalPolicyRepair || got.ResponseFailureGuard != nil {
		t.Fatalf("archived report got the new binding: %+v", got)
	}
	if err := validateSourceRepairs(snapshot, archived); err != nil {
		t.Fatal(err)
	}
}

func TestR85ConditionalAdviceKeepsUnverifiedResponseExplicit(t *testing.T) {
	fixture := strings.Replace(detectionFixture, "PLACE_GUARD", "", 1)
	_, snapshot := testDetectionSnapshot(t, fixture, "", "v2.3.4")
	report := repairReportFor(t, snapshot, "CM-G07")
	attachSourceRepairs(snapshot, &report)
	finding := report.Findings[0]
	binding := finding.SourceRepair
	if binding == nil || binding.Kind != responseAwareConditionalRepair || binding.ResponseFailureGuard != nil ||
		!strings.Contains(finding.Suggestion, "若业务要求调用成功") || strings.Contains(finding.Suggestion, "保留第") {
		t.Fatalf("an unproven response guard was treated as present: %+v", finding)
	}
	if err := validateSourceRepairs(snapshot, report); err != nil {
		t.Fatal(err)
	}
}
