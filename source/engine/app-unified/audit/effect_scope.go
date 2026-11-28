package audit

import (
	"bytes"
	"fmt"
)

const EffectScopePolicy = "source-effect-evidence-scope/1.0"

// EffectScope is a host-produced capability boundary, not an assessment of
// arbitrary model prose. Source analysis cannot mint runtime/commit evidence.
// Revalidation rebuilds dependencies from bytes rather than trusting cached ASTs.
type EffectScope struct {
	ID                string                  `json:"scope_id"`
	Actor             string                  `json:"actor"`
	Policy            string                  `json:"policy"`
	SourceDigest      string                  `json:"source_digest"`
	BusinessPolicySHA string                  `json:"business_policy_sha256"`
	SDKReferenceSHA   string                  `json:"sdk_reference_sha256"`
	FindingSHA        string                  `json:"finding_fields_sha256"`
	SourceBinding     string                  `json:"source_binding"`
	SDKCondition      string                  `json:"sdk_condition"`
	Dependency        *SourceSDKDependency216 `json:"conditional_dependency,omitempty"`
	SDKExecution      string                  `json:"sdk_execution"`
	LedgerCommit      string                  `json:"ledger_commit"`
	ProseSemantics    string                  `json:"prose_semantics"`
	PatchExecution    string                  `json:"patch_execution"`
}

func effectFindingSHA(f Finding) string {
	// Human review state is intentionally excluded; source/text edits are not.
	return Hash(JSON(struct {
		Category                          string
		Evidence                          Evidence
		Reason, Preconditions, Suggestion string
	}{f.Category, f.Evidence, f.Reason, f.Preconditions, f.Suggestion}))
}

func effectSnapshot(s Snapshot) Snapshot {
	// A separate, fixed analysis profile: no evaluation flags or stale indexes.
	x := Snapshot{Manifest: s.Manifest, Digest: s.Digest, Policy: s.Policy,
		sourceDependencies216: true, sdkPaths222: true, helperContextsR06: true,
		legacySDKReferenceR03: s.legacySDKReferenceR03, moduleSDK:s.moduleSDK, moduleContext:s.moduleContext}
	if !s.legacySDKReferenceR03 && severalGoDirectories(s) {
		return x
	}
	x.sdkPathIndex222 = buildSDKPathIndex222(x)
	x.helperContextIndexR06 = buildHelperContextsR06(x)
	return x
}

func sourceEffectScope(s Snapshot, f Finding) *EffectScope {
	if !sourceFixPins217(s) || Hash(JSON(s.Manifest)) != s.Digest || ValidateEvidence(s, f.Evidence) != nil {
		return nil
	}
	x := effectSnapshot(s)
	v := &EffectScope{Actor: "HOST_SOURCE_SCOPE_VERIFIER", Policy: EffectScopePolicy,
		SourceDigest: s.Digest, BusinessPolicySHA: Hash(JSON(s.Policy)),
		SDKReferenceSHA: Hash(JSON(sdkReference(x))), FindingSHA: effectFindingSHA(f),
		SourceBinding: "VALIDATED_LOCATION_ONLY", SDKCondition: "UNRESOLVED",
		SDKExecution: "NOT_OBSERVED", LedgerCommit: "NOT_OBSERVED",
		ProseSemantics: "UNVERIFIED", PatchExecution: "NOT_TESTED"}
	if x.sdkPathIndex222 != nil {
		v.Dependency = sourceSDKDependency216(x, f)
	}
	if v.Dependency != nil {
		v.SDKCondition = "NECESSARY_SOURCE_CONDITION_ONLY"
	}
	v.ID = "es_" + Hash(JSON(v))
	return v
}

// VerifyEffectScope rejects stale/cross-source/modified capability records.
// Success validates only this record; it does not approve the finding's prose.
func VerifyEffectScope(s Snapshot, f Finding, v *EffectScope) error {
	want := sourceEffectScope(s, f)
	if v == nil || want == nil || !bytes.Equal(JSON(want), JSON(v)) {
		return fmt.Errorf("EFFECT_SCOPE_BINDING_INVALID")
	}
	return nil
}

// VerifyEffectScopeLevel is deliberately closed: a source-only record can
// authorize only the exact host dependency/condition, never an SDK execution,
// ledger effect, exploit, arbitrary explanation or proposed patch.
func VerifyEffectScopeLevel(s Snapshot, f Finding, v *EffectScope, level string) error {
	if err := VerifyEffectScope(s, f, v); err != nil {
		return err
	}
	if level == "NECESSARY_SOURCE_CONDITION_ONLY" && v.Dependency != nil {
		return nil
	}
	return fmt.Errorf("EFFECT_SCOPE_LEVEL_UNSUPPORTED:%s", level)
}

func validateReportEffectScopes(s Snapshot, r Report) error {
	if r.Quality != nil && !validateScopedDiscovery(s, r) {
        return fmt.Errorf("SCOPED_DISCOVERY_BINDING_INVALID")
    }
    return validateReportEffectScopesWithStatic(s, r, false)
}

func usesSecurityPathProjection(ruleset string) bool {
	return usesStoreRoleConditions(ruleset) || ruleset == legacyDetectionRulesR19 || ruleset == legacyDetectionRulesR18 ||
		ruleset == legacyDetectionRulesR17
}

func validateReportEffectScopesWithStatic(s Snapshot, r Report, packageStaticCompleted bool) error {
	if r.Quality == nil {
		if r.Mode == "audit" && usesSecurityPathProjection(r.RulesetVersion) {
			return fmt.Errorf("AUDIT_QUALITY_REPORT_MISSING")
		}
		return nil
	}
	if r.RulesetVersion != "" && !usesSecurityPathProjection(r.RulesetVersion) && r.RulesetVersion != legacyDetectionRulesR09 &&
		r.RulesetVersion != legacyDetectionRulesR15 && r.RulesetVersion != legacyDetectionRulesR16 &&
		r.RulesetVersion != "0.5.0-detection-r03" && r.RulesetVersion != "0.5.0-detection-r04" &&
		r.RulesetVersion != "0.5.0-detection-r05" && r.RulesetVersion != "0.5.0-detection-r06" && r.RulesetVersion != "0.5.0-detection-r07" &&
		r.RulesetVersion != "0.5.0-detection-r08" {
		s.legacySDKReferenceR03 = true
	}
	q := r.Quality
	if len(q.ObjectRoleEchoes) != 0 && (!usesObjectRoleEchoes(r.RulesetVersion) ||
            len(q.Packages) != 0 || !usesSecurityPathProjection(r.RulesetVersion)) {
            return fmt.Errorf("OBJECT_ROLE_ECHO_SCOPE_INVALID")
        }
        if err := validateNumberedDiscoveryBindings(s, r); err != nil {
		return err
	}
	if err := validateDiscoveryDismissals(s, r); err != nil {
		return err
	}
	if !validateScopedSecurityReviews(s, r) {
		return fmt.Errorf("SCOPED_SECURITY_REVIEW_BINDING_INVALID")
	}
	if usesSecurityPathProjection(r.RulesetVersion) {
		if len(q.Packages) == 0 && !validSecurityPathProjection(s, r, packageStaticCompleted) {
			return fmt.Errorf("SECURITY_PATH_PROJECTION_INVALID")
		}
		if len(q.Packages) == 0 && !validAuthorityWithdrawals(r) {
			return fmt.Errorf("AUTHORITY_WITHDRAWAL_PROJECTION_INVALID")
		}
	} else {
		legacyDetection := r.RulesetVersion == legacyDetectionRulesR16 || r.RulesetVersion == legacyDetectionRulesR15 || r.RulesetVersion == legacyDetectionRulesR09
		if (legacyDetection || r.RulesetVersion == "0.5.0-detection-r08") && !validateStoreRolePaths(s, r) {
			return fmt.Errorf("STOREMAP_ROLE_PATH_BINDING_INVALID")
		}
		if legacyDetection && !validReentryRows(s, r) {
			return fmt.Errorf("REENTRY_PATH_BINDING_INVALID")
		}
	}
	if len(q.Packages) != 0 {
		if err := validatePackageAudits(s, r); err != nil {
			return err
		}
	}
	if err := validateNumericInit(s, r); err != nil { return err }
	if err := validateSourceRepairs(s, r); err != nil { return err }
	if err := validateIntegerOrderPublications(s,r); err != nil {return err}
    if err := validateLocalStringReportProofs(s, r); err != nil {
		return err
	}
	if err := validateReplayPreconditions(s, r); err != nil {
		return err
	}
	if q.EffectScopePolicy == "" && len(q.EffectScopes) == 0 {
		return nil
	} // historical reports
	if q.EffectScopePolicy != EffectScopePolicy || len(q.EffectScopes) != len(r.Findings) || s.Digest != r.SourceDigest {
		return fmt.Errorf("EFFECT_SCOPE_REPORT_INCOMPLETE")
	}
	for i, f := range r.Findings {
		if err := VerifyEffectScope(s, f, q.EffectScopes[i]); err != nil {
			return err
		}
	}
	return nil
}

const effectScopeContract = ` host_effect_scope is host-generated capability metadata. VALIDATED_LOCATION_ONLY verifies a source span, not an explanation. NECESSARY_SOURCE_CONDITION_ONLY applies ONLY to the exact conditional_dependency and its assumptions; it does not prove entry reachability or actual SDK success. NOT_OBSERVED SDK execution/ledger commit cannot be upgraded by text, model confidence, an SDK nil-error assumption, or a source Success return. Prose semantics remain UNVERIFIED and patch execution NOT_TESTED. Preserve those boundaries in reason, preconditions, suggestion and basis. Do not copy or invent host scope fields in model output. `
