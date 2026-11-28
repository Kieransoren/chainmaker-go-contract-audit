// Offline regression: exact request-body binding to preserved production tapes.
// This transport has no network fallback and never reads a provider credential.
package main

import (
	"byns/audit/audit"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type tapeID struct{}
type tape struct {
	next  int
	calls []audit.QualityCall
}
type replayTransport struct {
	mu                   sync.Mutex
	tapes                map[string]*tape
	bodies               int
	mismatches           int
	allowSchemaFailure   bool
	allowJSONFailure     bool
	allowProviderFailure bool
}

func (r *replayTransport) RoundTrip(q *http.Request) (*http.Response, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id, _ := q.Context().Value(tapeID{}).(string)
	t := r.tapes[id]
	if q.URL.String() != "https://api.deepseek.com/chat/completions" || t == nil || t.next >= len(t.calls) {
		return nil, fmt.Errorf("REPLAY_UNBOUND_REQUEST")
	}
	raw, e := io.ReadAll(io.LimitReader(q.Body, 128*1024+1))
	q.Body.Close()
	if e != nil || len(raw) > 128*1024 {
		return nil, fmt.Errorf("REPLAY_BODY_LIMIT")
	}
	c := t.calls[t.next]
	if audit.Hash(raw) != c.RequestSHA {
		r.mismatches++
		return nil, fmt.Errorf("REPLAY_REQUEST_BODY_CHANGED")
	}
	jsonFailurePrefix := "MODEL_JSON_INVALID: "
	if response, failure, ok := recordedProviderFailure209(c, q, r.allowProviderFailure); ok {
		t.next++
		r.bodies++
		return response, failure
	}
	jsonFailureRecorded := r.allowJSONFailure && len(c.Error) >= len(jsonFailurePrefix) && c.Error[:len(jsonFailurePrefix)] == jsonFailurePrefix && !json.Valid([]byte(c.RawOutput))
	if (c.Error != "" && !(r.allowSchemaFailure && c.Error == "MODEL_SCHEMA_INVALID") && !jsonFailureRecorded) || c.RawOutput == "" {
		return nil, fmt.Errorf("REPLAY_SUCCESS_TAPE_REQUIRED")
	}
	t.next++
	r.bodies++
	body := audit.JSON(map[string]interface{}{"choices": []map[string]interface{}{{"finish_reason": "stop", "message": map[string]string{"content": c.RawOutput}}}, "usage": map[string]int{"prompt_tokens": c.Usage.InputTokens, "completion_tokens": c.Usage.OutputTokens}})
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body)), Request: q}, nil
}
func main() {
	input := flag.String("recorded-results", "", "old successful production results")
	manifest := flag.String("manifest", "", "public source pins")
	out := flag.String("out", "", "new replay output directory")
	allowUnusedRepairSuffix := flag.Bool("allow-unused-repair-suffix", false, "record a single unused final repair after a source-validated first review; requires allow-validation-change")
	allowValidationChange := flag.Bool("allow-validation-change", false, "verify identical requests while recording changed host validation; not output-equivalence or new inference")
	allowSchemaFailure := flag.Bool("allow-recorded-schema-failure", false, "replay preserved MODEL_SCHEMA_INVALID content only; never network/incomplete failures")
	allowJSONFailure := flag.Bool("allow-recorded-json-failure", false, "offline replay of bound invalid JSON answer only; never HTTP/network or missing-output failures")
	legacyAdviceTools := flag.Bool("legacy-v205-advice-tools", false, "offline original205 context and field gates, without new source-bound advice tools")
	legacyOutcomeScopes := flag.Bool("legacy-v206-outcome-scopes", false, "offline original206 SDK/polarity/quoted-scope policy and context")
	legacyFieldSemantics := flag.Bool("legacy-v207-field-semantics", false, "offline original207 field order and advice-domain checks")
	legacyModelTransport := flag.Bool("legacy-v208-model-transport", false, "offline original208 HTTP lifecycle, errors and latency accounting")
	legacyInputMetadata := flag.Bool("legacy-v209-input-metadata", false, "offline original209 private-marker substring guard; never HTTP exposed")
	legacySourceFixes := flag.Bool("legacy-v216-source-fixes", false, "offline original216 SDK/map behavior; never HTTP exposed")
	legacySemanticGuards := flag.Bool("legacy-v217-semantic-guards", false, "offline original217 field-obligation behavior; never HTTP exposed")
	legacyClaimComposition := flag.Bool("legacy-v218-claim-composition", false, "offline original218 declaration/quotation/field composition; never HTTP exposed")
	legacyForwardCriticism := flag.Bool("legacy-v223-forwarding-criticism", false, "offline original223 forwarding-location policy; never HTTP exposed")
	legacyNumericValueChange := flag.Bool("legacy-v224-numeric-value-change", false, "offline original224 numeric proof vocabulary; never HTTP exposed")
	legacyReplayOrigin := flag.Bool("legacy-v236-replay-origin", false, "offline original236 provenance policy; never HTTP exposed")
	legacyStringAdvice := flag.Bool("legacy-v235-string-advice", false, "offline original235 advice expressions; never HTTP exposed")
	legacyReplayMethods := flag.Bool("legacy-v234-method-reads", false, "offline original234 method-read grammar; never HTTP exposed")
	legacyRuntimeLanguage := flag.Bool("legacy-v233-runtime-language", false, "offline original233 runtime phrase coverage; never HTTP exposed")
	legacySourceContracts := flag.Bool("legacy-v232-source-contracts", false, "offline original232 numeric and advice contracts; never HTTP exposed")
	legacyNumericGuardForms := flag.Bool("legacy-v231-range-forms", false, "offline original231 range guard grammar; never HTTP exposed")
	legacyMarkerReplacement := flag.Bool("legacy-v230-marker-replacement", false, "offline original230 marker call roles; never HTTP exposed")
	legacyInputPreservation := flag.Bool("legacy-v229-input-preservation", false, "offline original229 admitted-input advice gate; never HTTP exposed")
	legacyBusinessFields := flag.Bool("legacy-v228-business-field-repair", false, "offline original228 full-object business repair; never HTTP exposed")
	legacyBusinessNamespace := flag.Bool("legacy-v227-business-identifiers", false, "offline original227 repair protocol; unchanged gates; never HTTP exposed")
	legacyBusinessQuality := flag.Bool("legacy-v226-business-quality", false, "offline original226 prose gates/no business correction; never HTTP exposed")
	disableBusinessRepair := flag.Bool("disable-business-repair", false, "offline gate-only227 comparison; no additional correction")
	legacyReplayCoverage := flag.Bool("legacy-v225-replay-coverage", false, "offline original225 replay coverage and generic diagnostics; never HTTP exposed")
	legacyRejectedExamples := flag.Bool("legacy-v222-rejected-example-scope", false, "offline original222 negative-list validation; never HTTP exposed")
	legacyClaimScope := flag.Bool("legacy-v219-claim-scope", false, "offline original219 history/modular claim scope; never HTTP exposed")
	legacySourceDependencies := flag.Bool("legacy-v215-source-dependencies", false, "offline original215 source dependencies; never HTTP exposed")
	legacyRuntimePolarity := flag.Bool("legacy-v214-runtime-polarity", false, "offline original214 criticism scope; never HTTP exposed")
	legacyRuntimeAssertions := flag.Bool("legacy-v213-runtime-assertions", false, "offline original213 runtime-scope review; never HTTP exposed")
	legacyIdentityLiterals := flag.Bool("legacy-v212-identity-literals", false, "offline original212 suggestion checks; never HTTP exposed")
	legacyClosedBindings := flag.Bool("legacy-v211-closed-bindings", false, "offline original211 proof grammar; never HTTP exposed")
	legacyClosedFlows := flag.Bool("legacy-v210-closed-flows", false, "offline original210 flow decisions and SDK field gates; never HTTP exposed")
	allowProviderFailure := flag.Bool("allow-recorded-provider-failure", false, "offline synthetic recorded error-class replay; request SHA required, no original response bytes or paid retry")
	legacyContext := flag.Bool("legacy-v151-context", false, "offline ablation: omit only v1.5.2 scoped obligations/inspections to bind original baseline requests")
	legacyLanguage := flag.Bool("legacy-v162-language-context", false, "offline replay: omit only v1.6.3 language hints")
	legacyV163 := flag.Bool("legacy-v163-language-context", false, "offline replay: use original v1.6.3 hints instead of branch packets")
	legacyV165 := flag.Bool("legacy-v165-branch-context", false, "offline replay: original branch packets with duplicated examples")
	enableRepair := flag.Bool("enable-review-repair", false, "replay a tape containing bounded correction; old tapes keep correction disabled")
	legacyRepair := flag.Bool("legacy-v169-repair-context", false, "offline replay: original repair prompt and field protocol")
	legacyEvidence := flag.Bool("legacy-v170-evidence-validation", false, "offline replay: reject invalid model coordinates without exact-line host binding")
	legacyDecisions := flag.Bool("legacy-v171-decision-policy", false, "offline replay: omit decision constraints and their bounded corrections")
	legacyHost := flag.Bool("legacy-v172-host-validation", false, "offline replay: original reference and numeric-language validation")
	legacyDomain := flag.Bool("legacy-v173-domain-review", false, "offline replay: omit empty-value proofs, SDK package checks and initial field obligations")
	legacyLanguageValidation := flag.Bool("legacy-v174-language-validation", false, "offline replay: original numeric negation and GetState call-text validation")
	legacyBounds := flag.Bool("legacy-v175-review-bounds", false, "offline replay: original error locations, empty-value coverage and concurrency assumptions")
	legacySemantic := flag.Bool("legacy-v176-semantic-bounds", false, "offline replay: original copy-value, polarity, quotation and expression policy")
	legacyScopedText := flag.Bool("legacy-v177-scoped-text", false, "offline replay: original width, prior-input, escaped-expression and read-reference checks")
	legacySequence := flag.Bool("legacy-v178-string-sequences", false, "offline replay: omit conditional AST sequences and host preconditions")
	legacySequenceProtocol := flag.Bool("legacy-v179-sequence-protocol", false, "offline replay: original nested case-ID prompt/schema")
	legacyAttributed := flag.Bool("legacy-v180-attributed-corrections", false, "offline replay: original quote/correction validation")
	legacySourceBasis := flag.Bool("legacy-v181-source-basis", false, "offline replay: original basis writing guidance")
	legacyAdvice := flag.Bool("legacy-v182-advice-negation", false, "offline replay: original transfer advice negation check")
	legacyResponse := flag.Bool("legacy-v184-response-sequences", false, "offline replay: original string helper proof language")
	legacyPayloads := flag.Bool("legacy-v185-response-payloads", false, "offline replay: omit separate Response payload facts and coverage checks")
	legacyReturns := flag.Bool("legacy-v186-source-returns", false, "offline replay: omit source-stated return topics, compact context and local text changes")
	legacyReturnAdvice := flag.Bool("legacy-v187-return-advice", false, "offline replay: original helper example and acknowledgement wording checks")
	legacyExplanations := flag.Bool("legacy-v188-explanation-checks", false, "offline replay: original188 source order, return applicability and advice coverage")
	legacyReturnTopics := flag.Bool("legacy-v189-return-topic-quality", false, "offline replay: original189 standalone return text and payload advice coverage")
	legacyResponseComposition := flag.Bool("legacy-v190-response-composition", false, "offline replay: original190 caller/helper checks, independent topic coverage and repeated guide decoration")
	legacyResponsePredicates := flag.Bool("legacy-v191-response-predicates", false, "offline replay: original191 source text, response context and independent candidate advice checks")
	legacyGatePrecision := flag.Bool("legacy-v192-gate-precision", false, "offline replay: original192 source-assertion and positive ACK action gates")
	legacySDKPaths := flag.Bool("legacy-v193-sdk-success-paths", false, "offline replay: original193 context without typed SDK error-success paths")
	legacySDKPreconditions := flag.Bool("legacy-v194-sdk-preconditions", false, "offline replay: original194 preconditions and source-language checks")
	legacyNativeStages := flag.Bool("legacy-v195-native-stages", false, "offline replay: original195 context without staged native arithmetic")
	legacyBindingRecovery := flag.Bool("legacy-v196-review-binding-recovery", false, "offline replay: original196 parsed decision binding rejection without new repair")
	legacyNativeReport := flag.Bool("legacy-v197-native-report", false, "offline replay: original197 model text without HOST native report facts")
	legacyIdentityAdvice := flag.Bool("legacy-v199-identity-advice", false, "offline replay: original199 advice validation and input plans")
	legacyIdentityReferences := flag.Bool("legacy-v200-identity-references", false, "offline replay: original200 identity preconditions and field-plan context")
	legacyIdentityPredicates := flag.Bool("legacy-v201-identity-predicates", false, "offline replay: original201 identity predicate checks and field-plan context")
	legacyClaimEvidence := flag.Bool("legacy-v202-claim-evidence", false, "offline replay: original202 claim field checks and context")
	legacyClaimSemantics := flag.Bool("legacy-v203-claim-semantics", false, "offline replay: original203 claim grammar and concurrency negation")
	legacyContentPolarity := flag.Bool("legacy-v204-content-polarity", false, "offline replay: original204 numeric rejection and source-order prose checks")
	flag.Parse()
	if *allowUnusedRepairSuffix && !*allowValidationChange {
		panic("UNUSED_SUFFIX_REQUIRES_EXPLICIT_VALIDATION_CHANGE")
	}
	// No HTTP DTO exposes this private original-policy replay switch.
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		panic("PROJECT_ROOT_REQUIRED")
	}
	var old struct {
		Tasks []struct {
			ID     string       `json:"case_id"`
			Report audit.Report `json:"report"`
		} `json:"tasks"`
	}
	raw, e := os.ReadFile(*input)
	if e != nil || json.Unmarshal(raw, &old) != nil {
		panic("OLD_RESULTS_REQUIRED")
	}
	var public []struct {
		ID    string            `json:"case_id"`
		Path  string            `json:"path"`
		Files map[string]string `json:"files"`
	}
	raw, e = os.ReadFile(*manifest)
	if e != nil || json.Unmarshal(raw, &public) != nil || len(public) != len(old.Tasks) {
		panic("PUBLIC_INPUT_REQUIRED")
	}
	if e = os.Mkdir(*out, 0700); e != nil {
		panic(e)
	}
	oldByID := map[string]audit.Report{}
	transport := &replayTransport{tapes: map[string]*tape{}, allowSchemaFailure: *allowSchemaFailure, allowJSONFailure: *allowJSONFailure, allowProviderFailure: *allowProviderFailure}
	for _, t := range old.Tasks {
		if t.Report.Quality == nil || (t.Report.Quality.Execution != "COMPLETE" && !(*allowValidationChange && t.Report.Quality.Execution == "PARTIAL")) {
			panic("COMPLETE_TAPE_REQUIRED")
		}
		if _, ok := oldByID[t.ID]; ok {
			panic("DUPLICATE_CASE")
		}
		oldByID[t.ID] = t.Report
		transport.tapes[t.ID] = &tape{calls: t.Report.Quality.Calls}
	}
	http.DefaultTransport = transport // No delegate transport exists.
	config, _ := audit.DeepSeekConfig("recorded-replay-no-provider-credential")
	config.ProviderLabel = "recorded-response-replay"
	config.InputPriceUSD = 0
	config.OutputPriceUSD = 0
	config.PriceSource = "Offline recorded responses; zero new paid model calls; token counts are historical replayed usage."
	rows := []map[string]interface{}{}
	passed := 0
	start := time.Now()
	for _, item := range public {
		if !audit.SafeRelative(item.Path) {
			panic("INVALID_INPUT_PATH")
		}
		path := filepath.Join(root, filepath.FromSlash(item.Path))
		source, e := audit.SnapshotDir(path)
		if e != nil {
			panic(e)
		}
		if len(source.Manifest.Files) != len(item.Files) {
			panic("PIN_COUNT_MISMATCH")
		}
		for _, f := range source.Manifest.Files {
			if item.Files[f.Path] != f.SHA256 {
				panic("PIN_MISMATCH")
			}
		}
		old, exists := oldByID[item.ID]
		if !exists {
			panic("TAPE_ID_MISSING")
		}
		next, e := audit.Run(context.WithValue(context.Background(), tapeID{}, item.ID), audit.Store{Root: filepath.Join(*out, "store", item.ID)}, audit.Request{LegacyReplayOriginForEvaluation: *legacyReplayOrigin, LegacyStringAdviceForEvaluation: *legacyStringAdvice, LegacyReplayMethodsForEvaluation: *legacyReplayMethods, LegacyRuntimeLanguageForEvaluation: *legacyRuntimeLanguage, LegacySourceContractsForEvaluation: *legacySourceContracts, LegacyNumericGuardFormsForEvaluation: *legacyNumericGuardForms, LegacyMarkerReplacementForEvaluation: *legacyMarkerReplacement, LegacyBusinessInputPreservationForEvaluation: *legacyInputPreservation, LegacyBusinessFieldRepairForEvaluation: *legacyBusinessFields, LegacyBusinessRepairNamespaceForEvaluation: *legacyBusinessNamespace, LegacyBusinessQualityForEvaluation: *legacyBusinessQuality, DisableBusinessRepairForEvaluation: *disableBusinessRepair, LegacyReplayCoverageForEvaluation: *legacyReplayCoverage, LegacyNumericValueChangeForEvaluation: *legacyNumericValueChange, LegacyForwardingCriticismForEvaluation: *legacyForwardCriticism, LegacyRejectedExampleScopeForEvaluation: *legacyRejectedExamples, LegacyClaimScopeForEvaluation: *legacyClaimScope, LegacyClaimCompositionForEvaluation: *legacyClaimComposition, LegacySemanticGuardsForEvaluation: *legacySemanticGuards, LegacySourceFixesForEvaluation: *legacySourceFixes, LegacySourceDependenciesForEvaluation: *legacySourceDependencies, LegacyRuntimePolarityForEvaluation: *legacyRuntimePolarity, LegacyRuntimeAssertionsForEvaluation: *legacyRuntimeAssertions, LegacyIdentityLiteralsForEvaluation: *legacyIdentityLiterals, LegacyClosedBindingsForEvaluation: *legacyClosedBindings, LegacyClosedFlowsForEvaluation: *legacyClosedFlows, LegacyInputMetadataForEvaluation: *legacyInputMetadata, LegacyModelTransportForEvaluation: *legacyModelTransport, LegacyFieldSemanticsForEvaluation: *legacyFieldSemantics, LegacyOutcomeScopesForEvaluation: *legacyOutcomeScopes, LegacyAdviceToolsForEvaluation: *legacyAdviceTools, LegacyContentPolarityForEvaluation: *legacyContentPolarity, Path: path, Project: item.ID, Version: "recorded-response-regression", Mode: "audit", Model: config, DisableScopedObligationsForEvaluation: *legacyContext, DisableTransferLanguageHintsForEvaluation: *legacyLanguage, LegacyTransferLanguageHintsForEvaluation: *legacyV163, LegacyTransferBranchPacketsForEvaluation: *legacyV165, DisableReviewRepairForEvaluation: !*enableRepair, LegacyRepairFieldPlanForEvaluation: *legacyRepair, DisableDiscoveryEvidenceBindingForEvaluation: *legacyEvidence, DisableDecisionConstraintsForEvaluation: *legacyDecisions, LegacyHostValidationForEvaluation: *legacyHost, LegacyDomainReviewForEvaluation: *legacyDomain, LegacyLanguageValidationForEvaluation: *legacyLanguageValidation, LegacyReviewBoundsForEvaluation: *legacyBounds, LegacySemanticBoundsForEvaluation: *legacySemantic, LegacyScopedTextForEvaluation: *legacyScopedText, LegacyStringSequenceForEvaluation: *legacySequence, LegacySequenceProtocolForEvaluation: *legacySequenceProtocol, LegacyAttributedCorrectionForEvaluation: *legacyAttributed, LegacySourceFocusedBasisForEvaluation: *legacySourceBasis, LegacyAdviceNegationForEvaluation: *legacyAdvice, LegacyResponseStringSequencesForEvaluation: *legacyResponse, LegacyResponsePayloadsForEvaluation: *legacyPayloads, LegacySourceReturnContractsForEvaluation: *legacyReturns, LegacyReturnAdviceForEvaluation: *legacyReturnAdvice, LegacyResponseExplanationsForEvaluation: *legacyExplanations, LegacyReturnTopicQualityForEvaluation: *legacyReturnTopics, LegacyResponseCompositionForEvaluation: *legacyResponseComposition, LegacyResponsePredicatesForEvaluation: *legacyResponsePredicates, LegacyGatePrecisionForEvaluation: *legacyGatePrecision, LegacySDKSuccessPathsForEvaluation: *legacySDKPaths, LegacySDKPreconditionsForEvaluation: *legacySDKPreconditions, LegacyNativeStagesForEvaluation: *legacyNativeStages, LegacyReviewBindingRecoveryForEvaluation: *legacyBindingRecovery, LegacyNativeReportForEvaluation: *legacyNativeReport, LegacyIdentityAdviceForEvaluation: *legacyIdentityAdvice, LegacyIdentityReferencesForEvaluation: *legacyIdentityReferences, LegacyIdentityPredicatesForEvaluation: *legacyIdentityPredicates, LegacyClaimEvidenceForEvaluation: *legacyClaimEvidence, LegacyClaimSemanticsForEvaluation: *legacyClaimSemantics})
		unusedSuffix := e == nil && unusedRepairSuffix224(*allowUnusedRepairSuffix, transport.tapes[item.ID].calls, transport.tapes[item.ID].next, next)
		same := e == nil && next.SourceDigest == old.SourceDigest && next.Quality.Execution == old.Quality.Execution && bytes.Equal(audit.JSON(next.Findings), audit.JSON(old.Findings)) && bytes.Equal(audit.JSON(next.Quality.Candidates), audit.JSON(old.Quality.Candidates)) && transport.tapes[item.ID].next == len(transport.tapes[item.ID].calls)
		if *allowValidationChange {
			same = e == nil && next.SourceDigest == old.SourceDigest && (transport.tapes[item.ID].next == len(transport.tapes[item.ID].calls) || unusedSuffix)
		}
		if same {
			passed++
		}
		row := map[string]interface{}{"case_id": item.ID, "pass": same, "source_pinned": true, "calls_replayed": transport.tapes[item.ID].next, "semantic_and_fix_approval_unchanged": next.Gate == "REVIEW_REQUIRED" && next.Quality.Semantics == "UNREVIEWED" && next.Quality.FixVerification == "NOT_TESTED"}
		if unusedSuffix {
			unused := transport.tapes[item.ID].calls[transport.tapes[item.ID].next]
			row["unused_recorded_repair"] = map[string]interface{}{"stage": unused.Stage, "request_sha256": unused.RequestSHA, "raw_output_sha256": audit.Hash([]byte(unused.RawOutput)), "error": unused.Error, "executed": false}
		}
		if *allowValidationChange {
			row["report"], row["findings"], row["usage"] = next, next.Findings, next.Usage
			row["status"] = next.Quality.Execution
			row["original_execution"] = old.Quality.Execution
			row["findings_changed"] = !bytes.Equal(audit.JSON(next.Findings), audit.JSON(old.Findings))
			row["candidate_validation_changed"] = !bytes.Equal(audit.JSON(next.Quality.Candidates), audit.JSON(old.Quality.Candidates))
		}
		if e != nil {
			row["error"] = e.Error()
		}
		rows = append(rows, row)
	}
	result := map[string]interface{}{"status": "PASS", "contracts": len(public), "passed": passed, "rows": rows, "request_bodies_byte_identical": transport.bodies, "request_body_mismatches": transport.mismatches, "new_paid_model_calls": 0, "network_connections": 0, "chain_writes": 0, "wall_ms": time.Since(start).Milliseconds(), "scope": "Exact recorded-response regression, not new inference, accuracy evidence or model speedup."}
	result["host_validation_change_allowed"] = *allowValidationChange
	if *allowValidationChange {
		result["scope"] = "Identical HTTP request bodies and preserved model content, with host-validation changes recorded. Not identical outputs, new inference or online latency evidence."
	}
	if passed != len(public) || transport.mismatches != 0 {
		result["status"] = "FAIL"
	}
	if e = audit.AtomicWrite(filepath.Join(*out, "result.json"), audit.JSON(result)); e != nil {
		panic(e)
	}
	fmt.Println(string(audit.JSON(map[string]interface{}{"status": result["status"], "contracts": len(public), "passed": passed, "replayed_bodies": transport.bodies, "new_paid_model_calls": 0})))
	if result["status"] != "PASS" {
		os.Exit(1)
	}
}
