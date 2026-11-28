package audit

import (
	"context"
	"fmt"
)

const discoveryInputTooLarge = "MODEL_CONTEXT_LIMIT_COMPLETE_SOURCE_NOT_SENT"

func usesDiscoveryDismissals(version string) bool {
	return usesPackageDiscoveryRecovery(version) || version == legacyDetectionRulesR72
}

func usesPackageDiscoveryRecovery(version string) bool {
    return usesSDK230Rules(version) || version == legacyDetectionRulesR73
}

func usesSDK230Rules(version string) bool {
    return usesEligibleDiscoveryRules(version) || version == legacyDetectionRulesR74
}

func usesEligibleDiscoveryRules(version string) bool {
    return usesDeclarationEvidenceRules(version) || version == legacyDetectionRulesR75
}

func usesDeclarationEvidenceRules(version string) bool {
    return usesPackageStateRules(version) || version == legacyDetectionRulesR76
}

func usesPackageStateRules(version string) bool {
    return version == RuleVersion || version == legacyDetectionRulesR77
}

func scopedPromptForPackage(prompt string, inPackage bool) string {
	if inPackage {
		return prompt + packageAuditQualifier
	}
	return prompt
}

func undispatchedDiscoveryRefusal(call QualityCall) bool {
	return call.Stage == "discovery" && (call.Error == discoveryInputTooLarge || call.Error == localContextExceeded.Error()) &&
		call.Usage.Requests == 0 && call.RequestSHA == "" && call.RawOutput == ""
}

func (s *unifiedSession) recoverOversizedPackageDiscovery(ctx context.Context) bool {
	if !s.packageContext || s.r.RulesetVersion != RuleVersion || s.recoveryHalted ||
		s.q.DisableDiscoveryEvidenceBindingForEvaluation || ctx.Err() != nil {
		return false
	}
	calls := s.r.Quality.Calls
	if len(calls) == 0 || !undispatchedDiscoveryRefusal(calls[len(calls)-1]) {
		return false
	}
	packets := planScopedDiscoveryPolicy(s.source, s.r.Quality.SDK, true, true, true)
	if len(packets) == 0 {
		return false
	}
	s.ledgerScopeApplied = false
	// The normal discovery request was refused before dispatch. The same
	// checkpoint journal and resource limits apply to the new scoped calls.
	return s.runScopedDiscovery(ctx, packets)
}

func verifyPackageDiscovery(source Snapshot, child Report, calls []QualityCall, directory string) bool {
	var scoped []QualityCall
	refused := false
	for _, call := range calls {
		if call.PackageDirectory != directory {
			continue
		}
		if call.Stage == scopedDiscoveryStage {
			if !refused {
				return false
			}
			scoped = append(scoped, call)
		} else if undispatchedDiscoveryRefusal(call) {
			refused = true
		}
	}
	if len(child.Quality.DiscoveryPackets) != 0 && (!usesPackageDiscoveryRecovery(child.RulesetVersion) || !refused) {
		return false
	}
	return verifyScopedDiscovery(source, child, scoped, true)
}

func (s *unifiedSession) verifySessionEffectScopes() error {
	if !s.packageContext {
		return validateReportEffectScopes(s.source, s.r)
	}
	// The parent attributes child calls to a directory after the child step.
	if !verifyPackageDiscovery(s.source, s.r, s.r.Quality.Calls, "") {
		return fmt.Errorf("PACKAGE_SCOPED_DISCOVERY_BINDING_INVALID")
	}
	return validateReportEffectScopesWithStatic(s.source, s.r, false)
}
