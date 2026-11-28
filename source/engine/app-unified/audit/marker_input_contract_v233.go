package audit

import "regexp"

const markerInputContract233 = ` MARKER INPUT COMPATIBILITY: bind EACH proposed marker alternative to the exact original write and admitted source inputs. A generic validated-nonempty identifier is not a proof that admitted empty IDs/bodies are preserved. Spell the actual replacement constant or source-bound expression; preserve original accepted inputs, namespaces, payload/return, before-write duplicate rejection and every read/write error. A correct constant alternative does not validate another unsupported alternative. New input restrictions require a prior explicit separately approved redesign, not an approval sentence added afterward. No patch execution or semantic approval follows.`
const ambiguousMarkerCode233 = "BUSINESS_MARKER_ALTERNATIVE_INPUT_DOMAIN_UNPROVED"

var ambiguousMarker233 = regexp.MustCompile(`(?i)(?:(?:经|经过|通过)(?:了)?非空(?:值)?(?:校验|检查|验证)的(?:标识符|标识|ID)|validated[ \t]+non[- ]?empty[ \t]+(?:identifier|ID)|non[- ]?empty[ \t]+validated[ \t]+(?:identifier|ID))`)
var markerAlternativeDenied233 = regexp.MustCompile(`(?i)(?:do[ \t]+not|don't|never|must[ \t]+not|should[ \t]+not)[ \t]+(?:use|choose|write)[ \t]+(?:(?:an?|the)[ \t]+)?$`)

var markerContext233 = regexp.MustCompile(`(?i)(?:写入|标记|marker)`)

// The finite empty-ID source countermodel establishes a compatibility obligation.
// An unnamed proposed identifier is unresolved, not assumed to mean a parameter.
func ambiguousMarkerInputChecks233(s Snapshot, c BusinessCheck, d BusinessDecision) ([]BusinessQualityWitness227, []string) {
	if !s.sourceContracts233 || d.Disposition == "unresolved" || c.SourceStatus == "UNSUPPORTED_FLOW" || len(d.Suggestion) > 7200 {
		return nil, nil
	}
	f, ok := boundBusinessFunction227(s, c)
	if !ok {
		return nil, nil
	}
	domain := markerInputDomain222(s, c, f)
	if domain == nil || domain.Status != "EMPTY_IDENTIFIER_ADMITTED_IN_BOUND_MODEL" || domain.AdmittedInputs == nil || domain.AdmittedInputs[c.Requirement.Identifier] != "" {
		return nil, nil
	}
	witnesses := []BusinessQualityWitness227{}
	checks := []string{}
	text := d.Suggestion
	for _, loc := range ambiguousMarker233.FindAllStringIndex(text, -1) {
		before := afterBoundary215(text[:loc[0]], "。；;\n")
		if !markerContext233.MatchString(before) || !assertedBusinessSpan227(text, loc[0], loc[1]) || businessOutcomeDenied227(afterBoundary215(text[:loc[0]], "。；;\n，,")) || inputNegatedEnglish230.MatchString(before) || markerAlternativeDenied233.MatchString(before) || inputRedesignScoped230(text, loc[0], loc[1]) {
			continue
		}
		evidence := []Evidence{domain.Function, domain.MarkerWrite}
		valid := true
		for _, e := range evidence {
			valid = valid && ValidateEvidence(s, e) == nil
		}
		if !valid {
			continue
		}
		inputs := map[string]string{}
		for k, v := range domain.AdmittedInputs {
			inputs[k] = v
		}
		witnesses = append(witnesses, BusinessQualityWitness227{Policy: "source-bound-marker-alternative-input/1.0", SourceDigest: s.Digest, CheckID: c.ID, Field: "suggestion", TextDigest: Hash([]byte(text)), Start: loc[0], End: loc[1], Quote: text[loc[0]:loc[1]], Code: ambiguousMarkerCode233, Evidence: evidence, Countermodel230: inputs, Scope: "The original source admits this empty identifier. The proposed validated identifier is unnamed: its derivation and preservation of admitted inputs are unproved. This is ambiguity, not proof of an added specific guard, source execution, full-advice validity or an approved redesign."})
		checks = append(checks, ambiguousMarkerCode233+":suggestion")
	}
	return witnesses, checks
}
func sourceNeedsMarkerInputContract233(s Snapshot, checks []BusinessCheck) bool {
	if !s.sourceContracts233 {
		return false
	}
	for _, c := range checks {
		f, ok := boundBusinessFunction227(s, c)
		if !ok {
			continue
		}
		d := markerInputDomain222(s, c, f)
		if d != nil && d.Status == "EMPTY_IDENTIFIER_ADMITTED_IN_BOUND_MODEL" {
			return true
		}
	}
	return false
}
func markerRepairPrompt233(s Snapshot, plan *BusinessFieldRepairPlan229, prompt string) string {
	if !s.sourceContracts233 || plan == nil {
		return prompt
	}
	for _, item := range plan.Items {
		for _, target := range item.Targets {
			for _, w := range target.RejectedAssertions {
				if w.Code == ambiguousMarkerCode233 {
					return prompt + markerInputContract233
				}
			}
		}
	}
	return prompt
}
