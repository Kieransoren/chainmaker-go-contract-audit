package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/cloudwego/eino/compose"
)

const UnifiedVersion = "unified-audit-v2.4.4"

var unifiedScheduler = func() *compose.ToolScheduler {
	s, e := compose.NewToolScheduler(map[string]compose.ToolResourceLimit{"model": {MaxConcurrent: 4, MaxQueued: 8}})
	if e != nil {
		panic(e)
	}
	return s
}()
var reservationMu sync.Mutex

type unifiedSession struct {
	ledgerScopeApplied bool
	checkpoint           *recoveryJournal
	recoveryIndex        int
	recoveryHalted       bool
	sourceIncomplete222  bool
	packageProofDeferred bool
	packageContext       bool
	packages             []auditPackage
	q                    Request
	store                Store
	r                    Report
	source               Snapshot
	scan                 ScanResult
	caller               qualityCaller
	partial              bool
	begin                time.Time
	lifecycleMu          sync.Mutex
	active               sync.WaitGroup
	closed               bool
	overflow             []Finding
}

func UnifiedResourceStats() map[string]compose.ToolResourceStats { return unifiedScheduler.Stats() }

func runUnified(ctx context.Context, store Store, q Request, caller qualityCaller) (Report, error) {
	if e := validateRecoveryRequest(q); e != nil {
		return Report{}, e
	}
	if q.Model.Kind == "live" {
		q.Model.structuredInput210 = !q.LegacyInputMetadataForEvaluation
		q.Model.transport209 = !q.LegacyModelTransportForEvaluation
	}
	s := &unifiedSession{q: q, store: store, caller: caller, begin: time.Now()}
	s.r = Report{ID: NewID(), Schema: SchemaVersion, Revision: 1, Parent: q.Parent, Project: q.Project, BusinessVersion: q.Version, GeneratedAt: Now(), Engine: UnifiedVersion, EngineDigest: EngineDigest(), DeliveryBuild: DeliveryBuild, RulesetID: "chainmaker-go", RulesetVersion: RuleVersion, RuleDigest: RuleDigest(), PromptDigest: Hash([]byte(discoveryContract + "\n" + reviewContract + "\n" + noBusinessReviewContract)), Mode: "audit", AIStatus: "OFF", Coverage: []RuleCoverage{}, Findings: []Finding{}, Alerts: []Alert{}, Diagnostics: []Diagnostic{}, Reviews: []Review{}, Timings: map[string]int64{}, Quality: &QualityReport{Version: UnifiedVersion, Execution: "RUNNING", Semantics: "UNREVIEWED", FixVerification: "NOT_TESTED", Stages: []QualityStage{}, Candidates: []CandidateRecord{}, Calls: []QualityCall{}, Runtime: "Eino v0.3.23 / eino-runtime-next cancellation-aware resource fork", SourceExecuted: false}}
	if q.Project == "" || len(q.Project) > 128 || len(q.Version) > 64 {
		return s.r, fmt.Errorf("project required, labels too long")
	}
	if q.Parent != "" {
		if _, _, e := store.Load(q.Parent); e != nil {
			return s.r, fmt.Errorf("parent report not found")
		}
	}
	if q.Model.Kind == "live" {
		if e := validQualityConfig(q.Model); e != nil {
			return s.r, e
		}
	}
	chain := compose.NewChain[*unifiedSession, *unifiedSession]()
	for _, step := range []struct {
		name string
		fn   func(context.Context, *unifiedSession) error
	}{{"snapshot", snapshotStage}, {"static", staticStage}, {"discovery", discoveryStage}, {"candidate_review", reviewStage}, {"quality_gate", qualityStage}} {
		name, fn := step.name, step.fn
		chain.AppendLambda(compose.InvokableLambda(func(ctx context.Context, s *unifiedSession) (*unifiedSession, error) {
			s.lifecycleMu.Lock()
			if s.closed {
				s.lifecycleMu.Unlock()
				return s, fmt.Errorf("WORKFLOW_CLOSED")
			}
			s.active.Add(1)
			s.lifecycleMu.Unlock()
			defer s.active.Done()
			start := time.Now()
			err := ctx.Err()
			if err == nil {
				err = fn(ctx, s)
				if err == nil && name == "snapshot" {
					err = s.openRecovery()
				}
			}
			status := "COMPLETE"
			if err != nil {
				status = "FAILED"
			}
			s.r.Quality.Stages = append(s.r.Quality.Stages, QualityStage{name, status, time.Since(start).Milliseconds()})
			s.r.Timings[name] = time.Since(start).Milliseconds()
			return s, err
		}), compose.WithNodeName(name))
	}
	graph, e := chain.Compile(ctx)
	if e != nil {
		return s.r, e
	}
	_, e = graph.Invoke(ctx, s)
	// A cancelled graph may return while a cooperative stage is still unwinding.
	// Close entry before joining; no report/snapshot is read or saved until every
	// already-entered callback has stopped mutating the session.
	s.lifecycleMu.Lock()
	s.closed = true
	s.lifecycleMu.Unlock()
	s.active.Wait()
	if e != nil {
		if s.source.Digest == "" {
			return s.r, e
		}
		if len(s.packages) != 0 {
			s.finishPackageAudit()
		}
		s.partial = true
		s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"workflow", "WORKFLOW_INTERRUPTED", e.Error()})
		s.r.Quality.Execution = "PARTIAL"
		s.r.AnalysisStatus = "PARTIAL"
		s.r.Gate = "REVIEW_REQUIRED"
	}
	s.r.Timings["workflow_before_save"] = time.Since(s.begin).Milliseconds()
	// The immutable report is the commit marker. Persist duration is not yet
	// available inside those same bytes and is deliberately not fabricated.
	s.r.Quality.Stages = append(s.r.Quality.Stages, QualityStage{"save", "REPORT_JSON_COMMIT_MARKER", -1})
	e = store.Save(s.r, s.source)
	if e == nil && len(s.overflow) > 0 {
		dir, _ := store.Dir(s.r.ID)
		e = AtomicWrite(filepath.Join(dir, "raw-static-findings.json"), JSON(s.overflow))
	}
	return s.r, e
}

func snapshotStage(ctx context.Context, s *unifiedSession) error {
	var e error
	s.source, e = SnapshotDir(s.q.Path)
	if e != nil {
		return e
	}
	s.r.SourceDigest = s.source.Digest
	s.r.Manifest = s.source.Manifest
	if hasGoWorkspace(s.source.Manifest.Files) {
		s.partial = true
		s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{
			"source", "SDK_WORKSPACE_SELECTION_UNVERIFIED", "快照包含 go.work。工作区的模块选择与替换仍需核验。",
		})
	}
	if gaps := sourceImplementationGaps222(s.source); gaps != nil {
		s.sourceIncomplete222 = true
		s.partial = true
		s.r.Quality.ImplementationGaps222 = gaps
		s.r.Quality.SDK = sdkReference(s.source)
		s.r.Quality.AuditScope = []ScopeAssessment{{"source_completeness", "UNAVAILABLE_IMPLEMENTATION", incompleteSourceMessage222(gaps)}}
		s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"source", "SOURCE_IMPLEMENTATION_UNAVAILABLE", incompleteSourceMessage222(gaps)})
		return nil
	}
	if err := checkGoLineBudget(s.source); err != nil {
		return err
	}
	if severalGoDirectories(s.source) && (sdkReference(s.source).Status != "SDK_MULTIPLE_MODULES_NOT_VERIFIED" || layoutFromSnapshot(s.source)!=nil) {
		return s.preparePackageAudit(ctx)
	}
	if severalGoDirectories(s.source) {
		s.packageProofDeferred = true
		s.partial = true
		s.r.Quality.SDK = detectionSDKForSnapshot(s.source)
		note := "静态规则按 Go 包目录隔离，完整源码保留。跨包语义与模型复核仍需核验。"
		s.r.Quality.AuditScope = []ScopeAssessment{{"go_package_resolution", "PACKAGE_LOCAL_STATIC", note}}
		s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"source", "PACKAGE_SEMANTIC_REVIEW_DEFERRED", note})
		return nil
	}
	return prepareSourceAnalysis(ctx, s)
}

func prepareSourceAnalysis(ctx context.Context, s *unifiedSession) error {
	s.source.legacyHostValidation = s.q.LegacyHostValidationForEvaluation
	s.source.legacyIdentityAdvice200 = s.q.LegacyIdentityAdviceForEvaluation
	s.source.legacyIdentityReferences201 = s.q.LegacyIdentityReferencesForEvaluation
	s.source.legacyIdentityPredicates202 = s.q.LegacyIdentityPredicatesForEvaluation
	s.source.claimEvidence203 = !s.q.LegacyClaimEvidenceForEvaluation
	s.source.claimSemantics204 = !s.q.LegacyClaimSemanticsForEvaluation
	s.source.contentPolarity205 = !s.q.LegacyContentPolarityForEvaluation
	s.source.adviceProof206 = !s.q.LegacyAdviceToolsForEvaluation
	s.source.outcomeScopes207 = !s.q.LegacyOutcomeScopesForEvaluation
	s.source.fieldSemantics208 = !s.q.LegacyFieldSemanticsForEvaluation
	s.source.closedFlows211 = !s.q.LegacyClosedFlowsForEvaluation
	s.source.runtimeAssertions214 = !s.q.LegacyRuntimeAssertionsForEvaluation && !s.q.LegacyIdentityLiteralsForEvaluation
	s.source.runtimePolarity215 = !s.q.LegacyRuntimePolarityForEvaluation
	s.source.sourceDependencies216 = !s.q.LegacySourceDependenciesForEvaluation && !s.q.LegacyRuntimePolarityForEvaluation && !s.q.LegacyRuntimeAssertionsForEvaluation && !s.q.LegacyIdentityLiteralsForEvaluation
	s.source.sourceFixes217 = !s.q.LegacySourceFixesForEvaluation && s.source.sourceDependencies216 && !s.q.LegacyClosedBindingsForEvaluation && !s.q.LegacyClosedFlowsForEvaluation
	s.source.semanticGuards218 = !s.q.LegacySemanticGuardsForEvaluation && s.source.sourceFixes217 && !s.q.LegacyReviewBoundsForEvaluation && !s.q.LegacyDomainReviewForEvaluation
	s.source.claimComposition219 = !s.q.LegacyClaimCompositionForEvaluation && s.source.semanticGuards218
	s.source.claimScope220 = !s.q.LegacyClaimScopeForEvaluation && s.source.claimComposition219
	// Historical policy replays select the older claim-scope bundle. The new
	// necessary-path analysis is request-local and enabled only in the current bundle.
	s.source.sdkPaths222 = s.source.claimScope220 && s.source.semanticGuards218
	s.source.rejectedExampleScope223 = s.source.sdkPaths222 && !s.q.LegacyRejectedExampleScopeForEvaluation
	s.source.forwardingCriticism224 = s.source.sdkPaths222 && !s.q.LegacyForwardingCriticismForEvaluation
	s.source.numericValueChange225 = s.source.sdkPaths222 && !s.q.LegacyNumericValueChangeForEvaluation
	s.source.replayCoverage226 = s.source.sdkPaths222 && !s.q.LegacyReplayCoverageForEvaluation
	s.source.businessQuality227 = s.source.sdkPaths222 && !s.q.LegacyBusinessQualityForEvaluation
	s.source.businessRepairNamespace228 = s.source.businessQuality227 && !s.q.LegacyBusinessRepairNamespaceForEvaluation
	s.source.businessFieldRepair229 = s.source.businessRepairNamespace228 && !s.q.LegacyBusinessFieldRepairForEvaluation
	s.source.businessInputPreservation230 = s.source.businessFieldRepair229 && !s.q.LegacyBusinessInputPreservationForEvaluation
	s.source.businessMarkerReplacement231 = s.source.businessInputPreservation230 && !s.q.LegacyMarkerReplacementForEvaluation
	s.source.numericGuardForms232 = s.source.businessMarkerReplacement231 && !s.q.LegacyNumericGuardFormsForEvaluation
	s.source.sourceContracts233 = s.source.numericGuardForms232 && !s.q.LegacySourceContractsForEvaluation
	s.source.runtimeLanguage234 = s.source.sourceContracts233 && s.source.runtimeAssertions214 && !s.q.LegacyRuntimeLanguageForEvaluation
	s.source.replayMethods235 = s.source.runtimeLanguage234 && s.source.replayCoverage226 && !s.q.LegacyReplayMethodsForEvaluation
	s.source.replayHelpersR04 = s.source.replayMethods235 && !s.q.LegacyReplayHelpersForEvaluation
	s.source.stringAdvice236 = s.source.replayMethods235 && !s.q.LegacyStringAdviceForEvaluation
	s.source.replayOrigin237 = s.source.stringAdvice236 && !s.q.LegacyReplayOriginForEvaluation
	s.source.successConditions240 = s.source.replayOrigin237 && !s.q.LegacySuccessConditionsForEvaluation
	s.source.effectiveConditions241 = s.source.successConditions240 && !s.q.LegacyEffectiveConditionsForEvaluation
	// Historical claim-policy replays retain their original wire protocol.
	s.source.sourceRepairs242 = s.source.effectiveConditions241 && s.source.claimEvidence203 && !s.q.LegacySourceRepairsForEvaluation
	s.source.rejectedMappingScope243 = s.source.sourceRepairs242 && s.source.rejectedExampleScope223 && !s.q.LegacyRejectedMappingScopeForEvaluation
	s.source.hostSourceRepair244 = s.source.rejectedMappingScope243 && !s.q.LegacyHostSourceRepairForEvaluation
	s.source.functionContractsR05 = s.source.hostSourceRepair244 && !s.q.LegacyFunctionContractsForEvaluation
	s.source.helperContextsR06 = s.source.functionContractsR05 && !s.q.LegacyHelperContextsForEvaluation
	if s.source.replayOrigin237 {
		s.source.replayOriginContext237 = buildReplayOriginContext237(ctx, s.source)
	}
	if s.source.stringAdvice236 {
		s.source.stringAdviceRequest236 = &stringAdviceRequest236{digest: s.source.Digest, ctx: ctx}
	}
	s.r.PromptDigest = Hash([]byte(discoveryContract + "\n" + numericValueChangePrompt225(s.source, reviewContract) + "\n" + noBusinessReviewContract))
	s.source.identityLiterals213 = !s.q.LegacyIdentityLiteralsForEvaluation
	s.source.legacySDKRepairRouting213 = s.q.LegacyIdentityLiteralsForEvaluation
	s.source.legacyClosedBindings212 = s.q.LegacyClosedBindingsForEvaluation
	s.source.legacyDomainReview = s.q.LegacyDomainReviewForEvaluation
	s.source.legacyLanguageValidation = s.q.LegacyLanguageValidationForEvaluation
	s.source.legacyReviewBounds = s.q.LegacyReviewBoundsForEvaluation
	s.source.legacySemanticBounds = s.q.LegacySemanticBoundsForEvaluation
	s.source.legacyScopedText = s.q.LegacyScopedTextForEvaluation
	s.source.stringSequencesEnabled = !s.q.LegacyStringSequenceForEvaluation
	s.source.legacySequenceProtocol = s.q.LegacySequenceProtocolForEvaluation
	s.source.legacyAttributedCorrection = s.q.LegacyAttributedCorrectionForEvaluation
	s.source.legacySourceFocusedBasis = s.q.LegacySourceFocusedBasisForEvaluation
	s.source.legacyAdviceNegation = s.q.LegacyAdviceNegationForEvaluation
	s.source.legacyResponseSequences = s.q.LegacyResponseStringSequencesForEvaluation
	s.source.legacyResponsePayloads = s.q.LegacyResponsePayloadsForEvaluation
	s.source.legacyReturnContracts = s.q.LegacySourceReturnContractsForEvaluation
	s.source.legacyReturnAdvice188 = s.q.LegacyReturnAdviceForEvaluation
	s.source.legacyExplanation189 = s.q.LegacyResponseExplanationsForEvaluation
	s.source.legacyReturnTopic190 = s.q.LegacyReturnTopicQualityForEvaluation
	s.source.legacyResponseComposition191 = s.q.LegacyResponseCompositionForEvaluation
	s.source.legacyResponsePredicate192 = s.q.LegacyResponsePredicatesForEvaluation
	s.source.legacyGatePrecision193 = s.q.LegacyGatePrecisionForEvaluation
	s.source.legacySDKPreconditions195 = s.q.LegacySDKPreconditionsForEvaluation
	s.source.qualityFacts = buildSourceFacts(s.source)
	if s.source.sdkPaths222 {
		s.source.sdkPathIndex222 = buildSDKPathIndex222(s.source)
	}
	if s.source.closedFlows211 {
		s.source.closedFlowAnalysis211 = buildClosedFlows211(s.source)
		s.r.Quality.ClosedFlows211 = s.source.closedFlowAnalysis211
	}
	s.r.Quality.SourceFacts = s.source.qualityFacts
	s.r.Quality.BusinessChecks = checkReplayRequirements(s.source)
	if obligation := receiverReplayObligationR02(s.r.Quality.BusinessChecks); obligation != "" {
		s.r.PromptDigest = Hash([]byte(s.r.PromptDigest + "\n" + obligation + "\n" + receiverPlanOutputContractR02))
	}
	s.r.Quality.HelperInspections = inspectReplayHelpers(s.source)
	s.r.Quality.TransferTopics = buildTransferTopicChecks(s.source)
	s.r.Quality.AuditScope = auditScope(s.source, s.r.Quality.BusinessChecks)
	s.r.Quality.SDK = detectionSDKForSnapshot(s.source)
	if s.source.helperContextsR06 {
		s.source.helperContextIndexR06 = buildHelperContextsR06(s.source)
	}
	if !s.q.LegacySDKSuccessPathsForEvaluation {
		paths := SourceSDKSuccessPaths194(s.source)
		s.source.sdkSuccessPaths194 = &paths
		s.r.Quality.SDKSuccessPaths = &paths
	}
	if !s.q.LegacyNativeStagesForEvaluation {
		stages := SourceNativeStages196(s.source)
		s.source.nativeStages196 = &stages
		s.r.Quality.NativeStages196 = &stages
	}
	s.r.Quality.Observations = sourceObservations(s.source)
	if !s.q.DisableCallerToolsForEvaluation {
		s.r.Quality.CallerChecks = checkCallerPolicies(s.source, s.r.Quality.SDK)
	}
	if !s.q.DisableDecisionConstraintsForEvaluation {
		s.source.decisionProofs = buildDecisionProofs(s.source)
	} else {
		s.source.decisionProofs = &decisionProofIndex{}
	}
	s.source.reviewBounds = buildReviewBounds(s.source)
	if adviceToolsEnabled206(s.source) {
		s.source.rangeTools206 = buildRangeTools206(s.source, ctx)
	}
	s.r.Quality.ResponsePayloads = SourceResponsePayloadFlows(s.source)
	s.r.Quality.SourceReturns = SourceReturnChecks(s.source)
	s.r.Quality.ResponseEvents = SourceResponseEvents(s.source)
	s.r.Quality.ResponsePredicates = SourceResponsePredicates(s.source)
	if !s.source.legacyReturnContracts {
		status, note := "NOT_ESTABLISHED", "未建立受支持的源码自述返回约束；不表示符合外部业务需求，未确认外部策略。"
		if len(s.r.Quality.SourceReturns) > 0 {
			status, note = "SOURCE_STATED_ONLY", "已单独核对受支持的源码自述返回关系，包含未知或不符项；注释不是外部批准的业务策略，仍需人工确认。"
		}
		s.r.Quality.AuditScope = append(s.r.Quality.AuditScope, ScopeAssessment{"source_stated_return_contract", status, note})
	}
	return nil
}

func severalGoDirectories(s Snapshot) bool {
	first := ""
	for _, f := range s.Manifest.Files {
		if strings.HasSuffix(f.Path, ".go") {
			dir := path.Dir(f.Path)
			if first != "" && dir != first {
				return true
			}
			first = dir
		}
	}
	return false
}

func staticStage(ctx context.Context, s *unifiedSession) error {
	if len(s.packages) != 0 {
		err := s.packageStep(ctx, staticStage)
		if overflow := s.moduleStaticOverflow(); overflow != nil {
			return overflow
		}
		return err
	}
	s.scan = Scan(s.source)
	s.source.storeRolePaths = s.scan.SecurityPaths
	if s.scan.Coverage[5].Status == "NEEDS_SOURCE_REVIEW" {
		s.partial = true
	}
	for _, row := range s.scan.SecurityPaths {
		segments := [][]Evidence{row.Route, row.Effects}
		if role := row.StoreRole; role != nil {
			segments = append(segments, role.Guards, []Evidence{role.WriteConstructor})
			if role.RoleConstructor != nil {
				segments = append(segments, []Evidence{*role.RoleConstructor})
			}
		}
		for _, guard := range row.Authorities {
			segments = append(segments, []Evidence{guard.Identity, guard.Authority, guard.Decision})
			if guard.RoleRead != nil {
				segments = append(segments, guard.RoleRead.evidence())
			}
		}
		for _, segment := range segments {
			for _, evidence := range segment {
				if err := ValidateEvidence(s.source, evidence); err != nil {
					return fmt.Errorf("SECURITY_PATH_EVIDENCE_INVALID: %w", err)
				}
			}
		}
	}
	s.r.Quality.SecurityPaths = s.scan.SecurityPaths
	s.scan.Findings = append(s.scan.Findings, callerPolicyFindings(s.r.Quality.CallerChecks)...)
	s.scan.Findings = append(s.scan.Findings, nestedSDKErrorFindings(s.source, s.r.Quality.BusinessChecks)...)
	if !s.packageProofDeferred {
		s.scan.Findings = append(s.scan.Findings, unsignedRouteFindings(s.source)...)
	}
	s.r.Coverage = s.scan.Coverage
	s.r.Diagnostics = append(s.r.Diagnostics, s.scan.Diagnostics...)
	if len(s.scan.Findings) > 40 {
		s.overflow = s.scan.Findings
		s.r.Quality.StaticOverflow = len(s.scan.Findings) - 40
		s.r.Quality.FullStaticSHA = Hash(JSON(s.scan.Findings))
		s.r.Findings = append(s.r.Findings, s.scan.Findings[:40]...)
		return fmt.Errorf("STATIC_CANDIDATE_LIMIT: %d total; first 40 in report, all findings retained in hash-bound raw-static-findings.json; no model request", len(s.scan.Findings))
	}
	s.r.Findings = append(s.r.Findings, s.scan.Findings...)
	if len(s.scan.Diagnostics) > 0 {
		s.partial = true
	}
	return nil
}

func (s *unifiedSession) model(ctx context.Context, stage, prompt string, data, out interface{}) error {
	return s.modelWithInputLimit(ctx, stage, prompt, data, out, qualityInputByteLimit)
}

func (s *unifiedSession) modelWithInputLimit(ctx context.Context, stage, prompt string, data, out interface{}, limit int) error {
	if s.packageContext {
		if s.recoveryHalted {
			return fmt.Errorf("PACKAGE_REVIEW_HALTED_NO_NEW_DISPATCH")
		}
		prompt += packageAuditQualifier
		if binding:=s.source.moduleContext; binding!=nil {
			if input,ok:=data.(map[string]interface{});ok {
				input["source_module_context"]=binding
				prompt+=" The local module graph identifies the submitted main module, package owner, and explicit source replacements. The SDK reference describes the declared dependency; final transitive build selection and deployment are not established by source checksums."
			}
		}
		if stage == "candidate_review" {
			prompt += packageReviewPrerequisites
		}
		prompt, data = withDefaultReaders(s.source, prompt, data, limit)
		prompt, data = declarationDiscoveryContext(s.source, stage, prompt, data, limit)
	}
	var compaction *ReviewContextCompaction
	var discoveryCompaction *ReviewContextCompaction
	if input, ok := data.(map[string]interface{}); ok {
		prompt, input = s.withSourceAuthorityContext(stage, prompt, input, limit)
		prompt, input = s.withDiscoveryFixedRanges(stage, prompt, input, limit)
		if stage == "discovery" && s.packageContext && s.q.Model.ProviderLabel == "ollama-local" {
            prompt, input, s.ledgerScopeApplied = packageLedgerCandidates(s, prompt, input, limit)
            if s.ledgerScopeApplied {
                ctx = context.WithValue(ctx, objectDiscoveryFormatKey{}, []string{"CM-G01", "CM-G02", "CM-G03", "CM-G05", "CM-G06"})
            }
        }
        if stage == "discovery" && s.packageContext && !s.ledgerScopeApplied {
            prompt, input = addPackageDataContext(s.source, prompt, input, limit)
        }
        if stage == "discovery" && s.r.RulesetVersion == RuleVersion && !s.packageContext &&
            s.q.Model.ProviderLabel == "ollama-local" && hasObjectRolePolicy(s.source.Policy) {
            prompt, input = addCheckedOperationContext(s.source, s.scan, prompt, input, limit)
        }
        data = input
        if stage == "candidate_review" || stage == "business_review_repair" {
			if stage == "candidate_review" && !s.packageContext && s.q.Model.ProviderLabel == "ollama-local" {
                if ids, hasOrder := localPathReviewIDs(input); len(ids) != 0 {
                    ctx = context.WithValue(ctx, pathResponseFormatKey{}, ids)
                    prompt += pathDecisionInstructions
                    if categories, ok := input["enabled_categories"].([]string); ok && hasOrder {
                        input["enabled_categories"] = append(append([]string(nil), categories...), "CM-G07")
                    }
                }
            }
            if stage == "candidate_review" { prompt = emptyClaimReviewPrompt(prompt,input) }
            originalPrompt := prompt
            prompt, data, compaction = prepareReviewContext(s.source, prompt, input)
            if stage == "candidate_review" && (compaction == nil || compaction.AfterBytes > limit) {
                if shorter, ok := fitOptionalReviewProtocols(originalPrompt, input, limit); ok {
                    prompt, data, compaction = shorter, input, nil
                }
            }
		}
		if stage == "discovery" && !s.packageContext && s.q.Model.ProviderLabel == "ollama-local" &&
            input["source_lines"] == nil && strings.Contains(prompt, verifiedLineDiscoveryOutput) && hasObjectRolePolicy(s.source.Policy) {
            if categories, ok := input["enabled_categories"].([]string); ok && len(categories) > 0 {
                ctx = context.WithValue(ctx, objectDiscoveryFormatKey{}, append([]string(nil), categories...))
                ids := objectDiscoveryRuleIDs(s.scan, s.source)
                if len(ids) != 0 {
                    reference := prompt + objectRoleDiscoveryInstructions + objectDiscoveryReferenceInstructions
                    if packageContextFits(reference, input, limit) {
                        ctx = context.WithValue(ctx, objectRuleReferenceKey{}, ids)
                        prompt = reference
                    }
                }
                if len(ids) == 0 || ctx.Value(objectRuleReferenceKey{}) == nil {
                    if packageContextFits(prompt+objectRoleDiscoveryInstructions, input, limit) {
                        prompt += objectRoleDiscoveryInstructions
                    }
                }
            }
        }
		if stage == "discovery" && s.q.Model.ProviderLabel == "llama-cpp-local" {
			ctx, prompt, data = s.numberedObjectDiscovery(ctx, stage, prompt, input, limit)
		}
		if stage == "discovery" && ctx.Value(numberedDiscoveryKey{}) == nil && !s.q.DisableDiscoveryEvidencePoolForEvaluation {
			prompt, data, discoveryCompaction = prepareDiscoveryContext(s.source, prompt, input)
		}
	}
	prompt = conciseDiscoveryEvidence(stage, prompt, data, limit)
	ctx, prompt, data = s.numberedObjectDiscovery(ctx, stage, prompt, data, limit)
	ctx, prompt = s.packageReviewProtocol(ctx, stage, prompt, data, out, limit)
	c := s.q.Model
	c.InputByteLimit = limit
	lease, e := unifiedScheduler.Acquire(ctx, "model")
	if e != nil {
		return e
	}
	defer lease.Release()
	if s.checkpoint == nil && s.q.Model.Kind == "live" {
		reservationMu.Lock()
		e = s.store.Reserve(c)
		reservationMu.Unlock()
		if e != nil {
			return e
		}
	}
	rawOutput := ""
	requestSHA := ""
	ctx = context.WithValue(ctx, qualityRawOutputKey{}, func(text string) { rawOutput = text })
	ctx = context.WithValue(ctx, qualityRequestHashKey{}, func(digest string) { requestSHA = digest })
	u, e, replay := s.recoverableModel(ctx, stage, prompt, data, out, c, &rawOutput, &requestSHA)
	if s.packageContext && u.Requests > 0 && !settledRecoveryUsage(u) {
		s.recoveryHalted = true
		if e == nil {
			e = fmt.Errorf("PACKAGE_MODEL_USAGE_UNKNOWN")
		}
	}
	if s.r.Quality.Recovery != nil {
		s.r.Quality.Recovery.Blocked = s.recoveryHalted
		if e != nil && (strings.Contains(e.Error(), "RECOVERY_EFFECT_UNRESOLVED") || strings.Contains(e.Error(), "RECOVERY_MODEL_USAGE_UNKNOWN")) {
			s.r.Quality.Recovery.UnresolvedEffects = 1
		}
	}
	var routing *ClaimRoutingWitness
	var metadata *ReviewMetadataWitness
	if e != nil && e.Error() == "MODEL_SCHEMA_INVALID" && (stage == "candidate_review" || stage == "candidate_review_repair") {
		if target, ok := out.(*ReviewOutput); ok {
			if stage == "candidate_review" && c.ProviderLabel == "deepseek-official" && c.Model == "deepseek-flash" && c.JSONObject {
				if canonical, witness := normalizeBusinessReviewFormatMarker(rawOutput); witness != nil {
					*target = canonical
					metadata = witness
					e = nil
				}
			}
			if e != nil {
				if canonical, w, yes := routeMisfiledTransferClaims(rawOutput); yes {
					*target = canonical
					routing = w
					e = nil
				}
			}
		}
	}
	s.r.Quality.Calls = append(s.r.Quality.Calls, QualityCall{EvidenceProtocol: numberedEvidenceProtocol(ctx), Stage: stage, Usage: u, RawOutput: rawOutput, RequestSHA: requestSHA, ClaimRouting: routing, ReviewMetadata: metadata, Replay: replay, ContextCompaction: compaction, DiscoveryCompaction: discoveryCompaction})
	if s.packageContext && stage == "candidate_review" {
		if wire, err := json.Marshal(data); err == nil {
			call := &s.r.Quality.Calls[len(s.r.Quality.Calls)-1]
			call.InputContextBytes, call.InputContextLimit = len(prompt)+len(wire), limit
		}
	}
	if sequenceEnabled(s.source) || s.packageContext || stage == scopedDiscoveryStage || stage == scopedSecurityReviewStage {
		s.r.Quality.Calls[len(s.r.Quality.Calls)-1].PromptSHA = Hash([]byte(prompt))
		s.r.Quality.PromptDigestScope = "BASE_PROTOCOL_ONLY_FULL_PROMPTS_IN_CALLS"
	}
	if e != nil {
		s.r.Quality.Calls[len(s.r.Quality.Calls)-1].Error = e.Error()
	}
	if len(s.r.Quality.Calls) == 1 {
		s.r.Usage = u
	} else {
		addModelUsage(&s.r.Usage, u)
	}
	return e
}

func sourceInput(s *unifiedSession) map[string]interface{} {
	files := []map[string]string{}
	lines := []Evidence{}
	for _, f := range s.source.Manifest.Files {
		if strings.HasSuffix(f.Path, ".go") {
			files = append(files, map[string]string{"path": f.Path, "source": string(f.Data)})
			offset := 0
			for i, line := range bytes.SplitAfter(f.Data, []byte{'\n'}) {
				quote := bytes.TrimSuffix(line, []byte{'\n'})
				if len(bytes.TrimSpace(quote)) > 0 {
					lines = append(lines, Evidence{f.Path, offset, offset + len(quote), i + 1, i + 1, string(quote)})
				}
				offset += len(line)
			}
		}
	}
	enabled := []string{"CM-G01", "CM-G02", "CM-G03", "CM-G04", "CM-G05"}
	if len(s.source.Policy.Protected) > 0 {
		enabled = append(enabled, "CM-G06")
	}
	data := map[string]interface{}{"files": files, "source_lines": lines, "business_policy": s.source.Policy, "sdk_reference": s.r.Quality.SDK, "source_observations": s.r.Quality.Observations, "enabled_categories": enabled, "category_policy_mapping": map[string]string{"numeric_ranges": "CM-G05 only; numeric bounds are not caller authorization", "protected_methods": "CM-G06 only; requires declared caller access and guard policy"}}
	if roles := storeMapRoles(s.source.Policy); len(roles) != 0 {
		data["storemap_role_policies"] = roles
		data["storemap_role_scope"] = storeRoleScope
	}
	if len(s.source.Policy.Callers) > 0 {
		data["category_policy_mapping"].(map[string]string)["caller_requirements"] = "Explicit caller predicate: match=all requires every specified field; match=any requires at least one. Do not assume all when absent."
		if !s.q.DisableCallerToolsForEvaluation {
			data["caller_policy_checks"] = s.r.Quality.CallerChecks
		}
	}
	data["source_facts"] = factsFor(s.source)
	data["host_effect_scope_contract"] = effectScopeContract
	if contexts := helperContextInputsR06(s.source); len(contexts) > 0 {
		data["source_helper_contexts_r06"] = contexts
		data["source_helper_context_obligations_r06"] = helperContextObligationR06
	}
	if contexts := functionContractInputsR05(s.source); len(contexts) > 0 {
		data["source_function_contracts_r05"] = contexts
		data["source_function_contract_obligations_r05"] = functionContractObligationR05
	}
	if proofs := numericIntervalProofs233(s.source); len(proofs) > 0 {
		data["source_numeric_interval_proofs233"] = proofs
	}
	if paths := s.source.sdkSuccessPaths194; paths != nil {
		data["sdk_success_paths"] = sdkSuccessPathInput194(*paths)
		data["sdk_success_path_obligations"] = sdkSuccessPathObligations194
	}
	if stages := s.source.nativeStages196; stages != nil && len(stages.Traces) > 0 {
		data["native_transfer_stages"] = nativeStageInput196(*stages)
		data["native_transfer_stage_obligations"] = nativeStageObligations196
	}
	if flows := SourceResponsePayloadFlows(s.source); len(flows) > 0 {
		data["response_payload_flows"] = flows
		if !s.source.legacyReturnContracts {
			data["response_payload_flows"] = responsePayloadInput187(flows)
		}
	}
	if returns := SourceReturnChecks(s.source); len(returns) > 0 {
		data["source_return_checks"] = sourceReturnInput187(returns)
	}
	if events := SourceResponseEvents(s.source); len(events) > 0 {
		data["source_response_event_traces"] = responseEventInput189(events)
	}
	if predicates := SourceResponsePredicates(s.source); len(predicates) > 0 {
		data["source_response_predicates"] = responsePredicateInput192(predicates)
	}
	if len(factsFor(s.source).Transfers) > 0 {
		data["transfer_review_obligations"] = transferReviewObligations
	}
	if len(s.r.Quality.BusinessChecks) > 0 {
		data["business_checks"] = s.r.Quality.BusinessChecks
		for _, c := range s.r.Quality.BusinessChecks {
			if c.ToolVersion == nestedReplayVersion {
				data["nested_sdk_error_and_input_obligations"] = nestedSDKObligations
				for _, cause := range c.Causes {
					if cause.Code == nestedMarkerInputCause || cause.Code == nestedMarkerErrorCause {
						data["nested_sdk_marker_review_obligations"] = nestedMarkerReviewObligations
					}
				}
			}
		}
		if obligation := receiverReplayObligationR02(s.r.Quality.BusinessChecks); obligation != "" {
			data["receiver_replay_review_obligations_r02"] = obligation
		}
		if obligation := replayHelperObligationR04(s.r.Quality.BusinessChecks); obligation != "" {
			data["business_helper_return_obligations_r04"] = obligation
		}
		data["business_review_obligations"] = replayHelperReviewObligations
		if s.source.replayCoverage226 && replayCoverageExpanded226(s.r.Quality.BusinessChecks) {
			data["business_marker_obligations226"] = replayCoverageObligations226
		}
		if len(s.r.Quality.HelperInspections) > 0 {
			data["business_helper_inspections"] = compactReplayHelperInspections(s.r.Quality.HelperInspections)
		}
		data["category_policy_mapping"].(map[string]string)["replay_protection"] = "BIZ-R01 only; receipt uniqueness is not caller authorization and is reviewed in business_decisions"
	}
	if s.q.DisableScopedObligationsForEvaluation {
		delete(data, "transfer_review_obligations")
		delete(data, "business_review_obligations")
		delete(data, "business_helper_inspections")
		delete(data, "business_helper_return_obligations_r04")
	}
	return data
}
func discoveryStage(ctx context.Context, s *unifiedSession) error {
	if len(s.packages) != 0 {
		return s.packageStep(ctx, discoveryStage)
	}
	if s.sourceIncomplete222 {
		s.r.AIStatus = "SKIPPED_INCOMPLETE_SOURCE"
		return nil
	}
	for _, d := range s.scan.Diagnostics {
		if d.Code == "PARSE_ERROR" || d.Code == "MULTIPLE_PACKAGES" {
			s.r.AIStatus = "SKIPPED_INVALID_SOURCE"
			return nil
		}
	}
	if s.packageProofDeferred {
		s.r.AIStatus = "SKIPPED_PACKAGE_SEMANTICS"
		return nil
	}
	if s.q.Model.Kind == "off" || s.q.Model.Kind == "" {
		return nil
	}
	if s.q.Model.Kind == "mock" {
		s.r.AIStatus = "MOCK"
		return nil
	}
	discoverySourceChecks(&s.source)
	var data map[string]interface{}
	prompt := responsePayloadPrompt(s.source, discoveryContract)
	if s.packageContext && !s.q.DisableDiscoveryEvidenceBindingForEvaluation {
		data, prompt = packageDiscoveryInput(s), packageDiscoveryPrompt
	} else {
		data = sourceInput(s)
		data["rule_candidates"] = s.scan.Findings
        if s.q.Model.ProviderLabel == "ollama-local" && len(s.source.Policy.Protected) > 0 {
            data["category_policy_mapping"].(map[string]string)["protected_methods"] = declaredAccessDiscoveryInstructions
        }
	}
	if !s.q.DisableDiscoveryEvidenceBindingForEvaluation {
		addDiscoveryWriteChecks(s.source, data)
		if scope := s.source.discoveryVariableScope; scope != nil {
			data["go_declaration_scope"] = scope
		}
		prompt, data = fitIndexedDiscoveryContext(s.source, prompt, data, !s.q.DisableDiscoveryEvidencePoolForEvaluation)
	}
	if s.scopedDiscovery(ctx, prompt, data) {
		return nil
	}
	var out ModelOutput
        var refs []string
        if s.compactPackageDiscovery(ctx, prompt, data) {
		return nil
	}
	var modelErr error
        if s.r.RulesetVersion == RuleVersion && !s.packageContext && s.q.Model.ProviderLabel == "ollama-local" &&
            !s.q.DisableDiscoveryEvidenceBindingForEvaluation && len(objectDiscoveryRuleIDs(s.scan, s.source)) > 0 {
            var packet objectDiscoveryOutput
            modelErr = s.model(ctx, "discovery", prompt, data, &packet)
            out.Findings, refs = packet.Findings, packet.ExistingRuleIDs
        } else {
            modelErr = s.model(ctx, "discovery", prompt, data, &out)
        }
        if e := modelErr; e != nil {
        if s.recoverOversizedPackageDiscovery(ctx) {
            return nil
        }
		s.partial = true
		s.r.AIStatus = "FAILED"
		s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"discovery", "MODEL_FAILED", e.Error()})
		return nil
	}
	s.bindNumberedDiscoveryOutput(&out)
	if s.consumeDiscovery(out, nil) {
            s.recordDiscoveryRuleReferences(refs)
        }
	return nil
}

func (s *unifiedSession) consumeDiscovery(out ModelOutput, scope []DiscoverySourceSpan) bool {
	if out.Findings == nil || len(out.Findings) > 20 {
		s.partial = true
		s.r.AIStatus = "FAILED"
		s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"discovery", "MODEL_SCHEMA_INVALID", "findings must be an explicit array with at most 20 candidates"})
		return false
	}
	s.r.AIStatus = "OK"
	var dismissed []DiscoverySourceDismissal
	if usesDiscoveryDismissals(s.r.RulesetVersion) && scope == nil && !s.packageContext && !s.q.DisableDiscoveryEvidenceBindingForEvaluation {
		if number := len(s.r.Quality.Calls); number != 0 {
			dismissed = checkedDiscoveryDismissalsWithProofs(s.source, s.r.Quality.Calls[number-1], number, s.r.RulesetVersion == RuleVersion, true, true)
			s.r.Quality.DiscoveryDismissals = append(s.r.Quality.DiscoveryDismissals, dismissed...)
		}
	}
	for index, raw := range out.Findings {
		if len(dismissed) != 0 && dismissed[0].DraftNumber == index+1 {
			row := dismissed[0]
			s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"discovery", row.Check,
				fmt.Sprintf("candidate %d at %s:%d; original response retained", row.DraftNumber, row.Anchor.File, row.Anchor.StartLine)})
			dismissed = dismissed[1:]
			continue
		}
        if s.ledgerScopeApplied && raw.Category == "CM-G04" {
            s.partial = true
            s.r.Quality.RejectedModel = append(s.r.Quality.RejectedModel, raw)
            s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"discovery", "DISCOVERY_LEDGER_SCOPE_CONTRADICTED", "CM-G04 outside checked package operations"})
            continue
        }
		if !s.q.DisableDiscoveryEvidenceBindingForEvaluation {
			if ids := s.repeatedRuleEvidence(raw, scope); ids != "" {
                s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"discovery", "MODEL_RULE_GROUP_RESTATEMENT", fmt.Sprintf("model candidate %d repeats all source-checked occurrences: %s", index+1, ids)})
                continue
            }
            if s.r.RulesetVersion == RuleVersion && scope == nil && !s.packageContext &&
                s.q.Model.ProviderLabel == "ollama-local" && raw.Category == "CM-G06" {
                if id := objectRoleEchoID(s.scan, s.source, raw); id != "" {
                    s.r.Quality.ObjectRoleEchoes = append(s.r.Quality.ObjectRoleEchoes, ObjectRoleEcho{index + 1, id, raw})
                    s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"discovery", "MODEL_VERBATIM_RULE_ECHO_DEDUPLICATED", id})
                    continue
                }
            }
            if id := s.discoveryRuleRestatement(raw, scope); id != "" {
				s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"discovery", "MODEL_RULE_RESTATEMENT", fmt.Sprintf("model candidate %d repeats source-checked rule %s", index+1, id)})
				continue
			}
		}
		if raw.Category == "CM-G07" {
			s.r.Quality.RejectedModel = append(s.r.Quality.RejectedModel, raw)
			s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"discovery", "HOST_SECURITY_PATH_REQUIRED", "CM-G07 is emitted by source-path analysis"})
			continue
		}
		if !s.q.DisableDiscoveryEvidenceBindingForEvaluation {
			var binding *DiscoveryEvidenceBinding
			raw, binding = bindDiscoveryEvidence(s.source, raw, index)
			if binding != nil && (scope == nil || evidenceWithinDiscoveryScope(raw.Evidence, scope)) {
				s.r.Quality.EvidenceBindings = append(s.r.Quality.EvidenceBindings, *binding)
			}
		}
		if scope != nil && !evidenceWithinDiscoveryScope(raw.Evidence, scope) {
			s.r.Quality.RejectedModel = append(s.r.Quality.RejectedModel, raw)
			code := "SCOPED_EVIDENCE_OUTSIDE_PRIMARY"
        if ValidateEvidence(s.source, raw.Evidence) != nil {
            code = "SCOPED_EVIDENCE_UNBOUND"
        }
        s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"discovery", code, raw.Evidence.File})
			continue
		}
		valid, ds := ValidateModel(s.source, ModelOutput{Findings: []ModelFinding{raw}})
		if len(ds) > 0 || len(valid) != 1 {
			s.partial = true
			s.r.Quality.RejectedModel = append(s.r.Quality.RejectedModel, raw)
			s.r.Diagnostics = append(s.r.Diagnostics, ds...)
			continue
		}
		v := valid[0]
        if s.r.RulesetVersion == RuleVersion && declarationOnlyDiscoveryEvidence(s.source, v) {
            s.partial = true
            s.r.Quality.RejectedModel = append(s.r.Quality.RejectedModel, raw)
            s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"discovery", declarationEvidenceCheck,
                fmt.Sprintf("candidate %d at %s:%d; operation evidence required", index+1, v.Evidence.File, v.Evidence.StartLine)})
            continue
        }
		if (s.packageContext || scope != nil) && v.Category == "CM-G06" && len(s.source.Policy.Protected) == 0 {
			s.partial = true
			s.r.Quality.RejectedModel = append(s.r.Quality.RejectedModel, raw)
			s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"discovery", "NO_DECLARED_ACCESS_POLICY", v.ID + ": source proposal requires a business authorization policy"})
			continue
		}
		if !s.q.DisableDiscoveryEvidenceBindingForEvaluation {
			if method := ledgerOnlyCitation(s.source, v); method != "" {
                s.partial = true
                s.r.Quality.RejectedModel = append(s.r.Quality.RejectedModel, raw)
                s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"discovery", ledgerCategoryCheck,
                    fmt.Sprintf("%s:%d 引用的 %s 是 SDK 账本写操作。该位置缺少包级 Go 变量发生变化的依据，已保留原始候选。", v.Evidence.File, v.Evidence.StartLine, method)})
                continue
            }
            if callback := outOfPolicyLifecycleClaim(s.source, v); callback != "" {
				s.partial = true
				s.r.Quality.RejectedModel = append(s.r.Quality.RejectedModel, raw)
				s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"discovery", lifecyclePolicyCheck, callback + " is outside the declared application policy. Platform lifecycle permissions require separate evidence."})
				continue
			}
			if name := authoritySignatureOnly(s.source, v); name != "" {
				s.partial = true
				s.r.Quality.RejectedModel = append(s.r.Quality.RejectedModel, raw)
				s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"discovery", "AUTHORITY_IMPLEMENTATION_EVIDENCE_REQUIRED",
					fmt.Sprintf("模型候选 %d 待复核：%s:%d 仅引用 %s 的函数签名。请核对入口策略，并补充鉴权分支、调用点或受保护操作的源码证据。", index+1, v.Evidence.File, v.Evidence.StartLine, name)})
				continue
			}
		}
		if !s.q.DisableDiscoveryEvidenceBindingForEvaluation {
			if code, detail := permissionDraftHold(s.source, s.r.Quality.SecurityPaths, v); code != "" {
				s.partial = true
				s.r.Quality.RejectedModel = append(s.r.Quality.RejectedModel, raw)
				s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"discovery", code,
					fmt.Sprintf("%s:%d，%s", v.Evidence.File, v.Evidence.StartLine, detail)})
				continue
			}
		}
		merged := false
		for i, f := range s.r.Findings {
			if f.Category == v.Category && f.Evidence.File == v.Evidence.File && f.Evidence.Start < v.Evidence.End && v.Evidence.Start < f.Evidence.End {
				// Keep the original rule evidence and identity, attach model text separately.
				s.r.Findings[i].ModelExplanation = &ModelFinding{Category: v.Category, Evidence: v.Evidence, Reason: v.Reason, Preconditions: v.Preconditions, Suggestion: v.Suggestion}
				merged = true
				break
			}
		}
		if !merged {
			s.r.Findings = append(s.r.Findings, v)
		}
	}
	return true
}

func reviewStage(ctx context.Context, s *unifiedSession) error {
	if len(s.packages) != 0 {
		return s.packageStep(ctx, reviewStage)
	}
	if s.sourceIncomplete222 || s.packageProofDeferred {
		check := "SOURCE_IMPLEMENTATION_UNAVAILABLE"
		if s.packageProofDeferred {
			check = "PACKAGE_SEMANTIC_REVIEW_DEFERRED"
		}
		for i, f := range s.r.Findings {
			s.r.Quality.Candidates = append(s.r.Quality.Candidates, CandidateRecord{ID: fmt.Sprintf("candidate-%04d", i+1), Original: f, Draft: f, Disposition: "unresolved", Checks: []string{check}})
		}
		return nil
	}
	for i, f := range s.r.Findings {
		draft := f
		if f.ModelExplanation != nil {
			draft.Reason = f.ModelExplanation.Reason
			draft.Preconditions = f.ModelExplanation.Preconditions
			draft.Suggestion = f.ModelExplanation.Suggestion
		}
		draft.ModelExplanation = nil
		draft.ExplanationCheck = nil
		s.r.Quality.Candidates = append(s.r.Quality.Candidates, CandidateRecord{ID: fmt.Sprintf("candidate-%04d", i+1), Original: f, Draft: draft, Disposition: "unresolved", Checks: candidateChecks(s.source, draft, s.r.Quality.SDK)})
		s.r.Quality.Candidates[len(s.r.Quality.Candidates)-1].LocalStringProof = sourceLocalStringProof(s.source, draft)
	}
	if len(s.r.Findings) == 0 && len(s.r.Quality.BusinessChecks) == 0 && len(s.r.Quality.TransferTopics) == 0 && len(s.r.Quality.SourceReturns) == 0 {
		return nil
	}
	if s.q.Model.Kind != "live" || s.r.AIStatus != "OK" {
		return nil
	}
	if skipClosedFlowReview211(s) {
		return nil
	}
	data := sourceInput(s)
	delete(data, "source_lines")
	inputs := []map[string]interface{}{}
	initialPlans := map[string]RepairFieldPlan{}
	needReviewBounds := false
	needEnvironmentCleanup := false
	for _, c := range s.r.Quality.Candidates {
		inputs = append(inputs, map[string]interface{}{"candidate_id": c.ID, "finding": c.Draft, "checks": c.Checks, "required_claim_facts": requiredClaimFacts(s.source, c.Draft), "required_transfer_facts": requiredTransferFacts(s.source, c.Draft)})
		addCheckedWriteReview(s.source, c.Draft, inputs[len(inputs)-1])
		addLocalScopeReview(s.source, c.Draft, inputs[len(inputs)-1])
		inputs[len(inputs)-1]["host_effect_scope"] = sourceEffectScope(s.source, c.Draft)
		if proof := sourceLocalStringProof(s.source, c.Draft); proof != nil {
			inputs[len(inputs)-1]["host_local_string_paths"] = proof
		}
		if catalog := sourceFieldCatalog242(s.source, c.Draft); len(catalog) > 0 {
			inputs[len(inputs)-1]["source_field_catalog242"] = catalog
		}
		if proof := environmentContract241(s.source, c.Draft); proof != nil {
			inputs[len(inputs)-1]["host_effective_environment_contract241"] = proof
		}
		if proof, _ := environmentAdviceCleanup(s.source, c.Draft); proof != nil {
			inputs[len(inputs)-1]["host_environment_advice_cleanup"] = proof
			needEnvironmentCleanup = true
		}
		if roles := identityRoles241(s.source, c.Draft); roles != nil {
			inputs[len(inputs)-1]["host_original_identity_roles241"] = roles
		}
		if contracts := numericClaimContracts233(s.source, c); len(contracts) > 0 {
			inputs[len(inputs)-1]["numeric_claim_contracts233"] = contracts
		}
		if plan := sdkPreconditionInput195(s.source, c.Draft); plan != nil {
			inputs[len(inputs)-1]["host_sdk_precondition_plan"] = plan
		}
		if ids := requiredSequenceCases(s.source, c.Draft); len(ids) > 0 {
			inputs[len(inputs)-1]["required_precondition_cases"] = ids
		}
		if constraints := decisionConstraints(s.source, c.Draft); len(constraints) > 0 {
			inputs[len(inputs)-1]["decision_constraints"] = decisionConstraintInput187(s.source, constraints)
		}
		if forwards := writeErrorForwardFacts(s.source, c.Draft); len(forwards) > 0 {
			inputs[len(inputs)-1]["write_error_forwarding"] = forwards
			needReviewBounds = true
		}
		needReviewBounds = needReviewBounds || c.Draft.Category == "CM-G03"
		paths := pathsForFinding(s.r.Quality.SecurityPaths, c.Draft)
		if role := matchingStoreRole(s.source.storeRolePaths, c.Draft); role != nil && role.FindingID != c.Draft.ID {
			paths = append(paths, *role)
		}
		if len(paths) > 0 {
			inputs[len(inputs)-1]["host_security_paths"] = paths
			var linked []LocalConstantBinding
			for _, row := range paths {
				for _, proof := range s.source.localConstantUses {
					if proof.ID == row.EntryBindingID {
						linked = append(linked, proof)
					}
				}
			}
			if len(linked) > 0 {
				inputs[len(inputs)-1]["host_entry_constant_bindings"] = linked
			}
		}
		if !s.q.LegacyDomainReviewForEvaluation && !s.q.DisableInitialFieldPlanForEvaluation {
			if plan := buildRepairFieldPlan(s.source, c); len(plan.Failures) > 0 || plan.WriteConservation222 != nil {
				inputs[len(inputs)-1]["repair_field_plan"] = plan
				initialPlans[c.ID] = plan
			}
		}
	}
	data["candidates"] = inputs
	prompt := qualityReviewPromptForCandidates(len(s.r.Quality.BusinessChecks) > 0, len(s.r.Quality.TransferTopics) > 0, s.r.Quality.Candidates)
	if len(s.r.Quality.BusinessChecks) == 0 && len(s.r.Quality.TransferTopics) == 0 && len(s.r.Quality.SourceReturns) == 0 && sourceNativeReviewOnly242(s.source, s.r.Quality.Candidates) {
		prompt = nativeRepairProtocol + transferReviewContract
	}
	for _, row := range s.r.Quality.SecurityPaths {
		if row.Status != delegatedAuthorityReview {
			prompt += securityPathReviewContract
			break
		}
	}
	for _, row := range s.r.Quality.SecurityPaths {
		if row.ReentryState != nil {
			prompt += reentryStateReviewContract
			break
		}
	}
	prompt = numericValueChangePrompt225(s.source, prompt)

	prompt = sequenceReviewPrompt(s.source, s.r.Quality.Candidates, prompt)
	if !s.q.LegacySemanticBoundsForEvaluation && !s.q.LegacyReviewBoundsForEvaluation && !s.q.LegacyDomainReviewForEvaluation {
		prompt += semanticBoundsContract
	}
	if needReviewBounds && !s.q.LegacyReviewBoundsForEvaluation && !s.q.LegacyDomainReviewForEvaluation {
		prompt += reviewBoundsContract
	}
	if len(initialPlans) > 0 {
		s.r.Quality.InitialFieldPlans = initialPlans
		prompt += repairFieldContract
	}
	if !s.q.DisableScopedObligationsForEvaluation && !s.q.DisableTransferLanguageHintsForEvaluation {
		if s.q.LegacyTransferLanguageHintsForEvaluation {
			if hints := transferLanguageHints(s.source, s.r.Quality.Candidates); len(hints) > 0 {
				data["transfer_semantic_language_hints"] = hints
			}
		} else if s.q.LegacyTransferBranchPacketsForEvaluation {
			if packets := transferBranchPackets(s.source, s.r.Quality.Candidates); len(packets) > 0 {
				data["transfer_branch_packets"] = packets
				prompt += transferBranchReviewContract
			}
		} else if view, packets := transferBranchReviewInput(s.source, s.r.Quality.Candidates); len(packets) > 0 {
			data["source_facts"], data["transfer_branch_packets"] = view, packets
			prompt += transferBranchReviewContract + transferCompactReviewContract
		}
	}
	if len(s.r.Quality.TransferTopics) > 0 {
		data["transfer_topic_checks"] = s.r.Quality.TransferTopics
		prompt += transferTopicReviewContract
	}
	prompt = sourceFocusedReviewPrompt(s.source, s.r.Quality.Candidates, prompt)
	prompt = sourceReturnReviewPrompt(s.source, prompt)
	if sourceNeedsMarkerInputContract233(s.source, s.r.Quality.BusinessChecks) {
		prompt += markerInputContract233
	}
	prompt = sourceFieldPrompt242(s.source, data, prompt)
	if receiverReplayObligationR02(s.r.Quality.BusinessChecks) != "" {
		prompt += receiverPlanOutputContractR02
	}
	if needEnvironmentCleanup {
		prompt += " If advice removes the only os use identified by host_environment_advice_cleanup, explicitly remove that file's unused import. Do not imply required map keys without a source check."
	}
	for _, check := range s.r.Quality.BusinessChecks {
		if directReplayKeyRepair(check) {
			prompt += " When aligning marker keys, preserve this order explicitly: handle the marker read error, reject a duplicate, then check each write error after its own SDK call."
			break
		}
	}
	var out ReviewOutput
	if !s.packageContext && len(s.r.Quality.DiscoveryPackets) != 0 && !reviewFits(s.source, prompt, data, qualityInputByteLimit) {
		s.reviewScopedSecurity(ctx)
		return nil
	}
	if e := s.dispatchCandidateReview(ctx, prompt, data, inputs, &out); e != nil {
		s.partial = true
		s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"review", "MODEL_REVIEW_FAILED", e.Error()})
		return nil
	}
	updated, e := applyReviewConfigured(s.source, s.r.Quality.Candidates, out, s.r.Quality.SDK, !s.q.DisableDecisionConstraintsForEvaluation)
	updated, e = s.repairReview(ctx, s.r.Quality.Candidates, out, updated, e)
	if e != nil {
		s.partial = true
		s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"review", "REVIEW_BINDING_REJECTED", e.Error()})
		return nil
	}
	s.r.Quality.Candidates = updated
	for i := range s.r.Quality.Candidates {
		effectiveStage := "candidate_review"
		if repair := s.r.Quality.ReviewRepair; repair != nil && repair.Status == "PASSED_HOST_CHECKS_REVIEW_REQUIRED" {
			for _, id := range repair.CandidateIDs {
				if id == s.r.Quality.Candidates[i].ID {
					effectiveStage = "candidate_review_repair"
				}
			}
		}
		for _, call := range s.r.Quality.Calls {
			if call.Stage != effectiveStage {
				continue
			}
			if call.ClaimRouting != nil {
				for _, id := range call.ClaimRouting.Candidates {
					if id == s.r.Quality.Candidates[i].ID {
						s.r.Quality.Candidates[i].ProposalSchemaActor = call.ClaimRouting.Actor
					}
				}
			}
		}
	}
	business, businessErr := applyBusinessReview(s.source, s.r.Quality.BusinessChecks, out.BusinessDecisions, s.r.Quality.SDK)
	business, businessErr = s.repairBusinessReview227(ctx, s.r.Quality.BusinessChecks, out.BusinessDecisions, business, businessErr)
	s.r.Quality.BusinessChecks = business
	if businessErr != nil {
		s.partial = true
		s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"business_review", "BUSINESS_REVIEW_UNRESOLVED", businessErr.Error()})
	}
	topics, topicErr := applyTransferTopicReview(s.source, s.r.Quality.TransferTopics, out.TransferTopicDecisions)
	s.r.Quality.TransferTopics = topics
	if topicErr != nil {
		s.partial = true
		s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"transfer_topic_review", "TRANSFER_TOPIC_REVIEW_UNRESOLVED", topicErr.Error()})
	}
	returns, returnErr := applySourceReturnReview(s.source, s.r.Quality.SourceReturns, out.SourceReturnDecisions)
	s.r.Quality.SourceReturns = returns
	if returnErr != nil {
		s.partial = true
		s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"source_return_review", "SOURCE_RETURN_REVIEW_UNRESOLVED", returnErr.Error()})
	}
	s.r.Findings = []Finding{}
	for i, c := range updated {
		if s.packageContext && s.q.Model.PackageAnchors && s.q.Model.ProviderLabel == "ollama-local" &&
			!s.q.DisableDecisionConstraintsForEvaluation {
			if checks := packageReviewFieldChecks(c); len(checks) != 0 {
				updated[i].Disposition = "unresolved"
				updated[i].Checks = append(updated[i].Checks, checks...)
				s.r.Findings = append(s.r.Findings, c.Original)
				s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"quality", "PACKAGE_REVIEW_FIELDS_UNRESOLVED",
					c.ID + ": " + strings.Join(checks, ", ")})
				s.partial = true
				continue
			}
		}
		if role := matchingStoreRole(s.source.storeRolePaths, c.Original); role != nil && role.FindingID == c.Original.ID &&
			role.Status == storeRolePathMissing && c.Disposition == "withdraw" {
			updated[i].Disposition = "unresolved"
			updated[i].Checks = append(updated[i].Checks, "HOST_STOREMAP_ROLE_EVIDENCE_REQUIRES_REVIEW")
			s.r.Findings = append(s.r.Findings, c.Original)
			s.partial = true
			continue
		}
		if c.Original.Category == "CM-G07" && len(pathsForFinding(s.r.Quality.SecurityPaths, c.Original)) > 0 {
			// The static trace establishes source order, not a runtime re-entry.
			// Keep the model's proposal in the review record and surface the
			// source-bound observation until the runtime premise is established.
			updated[i].Disposition = "unresolved"
			s.r.Findings = append(s.r.Findings, c.Original)
			s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"review", "CROSS_CONTRACT_RUNTIME_REVIEW_REQUIRED", c.Original.ID})
			continue
		}
		if c.Disposition == "withdraw" {
			continue
		}
		f := c.Draft
		if authorityWithdrawalPending(c) {
			f = c.Original
		}
		if retainedRulePatch(c) {
			f = c.Original
			if binding := sdkSuccessPreconditions195(s.source, f); binding != nil {
				f.Preconditions = binding.Text
			}
		}
		if decision := effectiveCandidateDecision244(c); decision != nil && c.Disposition == "revise" {
			f = patchFinding(f, decision.Patch)
		}
		if c.PreconditionBinding != nil && c.Disposition != "unresolved" {
			f.Preconditions = c.PreconditionBinding.Text
		}
		if c.SDKPreconditionBinding != nil && c.Disposition != "unresolved" {
			f.Preconditions = c.SDKPreconditionBinding.Text
		}
		if !s.q.LegacyNativeReportForEvaluation && c.SourceFields242 == nil {
			if binding := nativeReportBinding198(s.source, c, f); binding != nil {
				updated[i].NativeReportBinding = binding
				f.Reason, f.Preconditions = binding.Reason, binding.Preconditions
			}
		}
		updated[i].EnvironmentConditions241 = nil
		updated[i].SuccessConditions240 = nil
		if c.Disposition != "unresolved" {
			if binding := sourceSuccessBinding240(s.source, f); binding != nil {
				updated[i].SuccessConditions240 = binding
				f.Preconditions = binding.Text
			}
		}
		if c.Disposition != "unresolved" {
			if binding := environmentBinding241(s.source, f); binding != nil {
				updated[i].EnvironmentConditions241 = binding
				f.Preconditions = binding.Text
			}
		}
		if evidence := integerOrderForPublication(s.source,c); evidence != nil && fieldsOfInteger(f) == evidence.Proposed {
            updated[i].IntegerOrder=evidence
            f.Reason,f.Preconditions,f.Suggestion=evidence.Published.Reason,evidence.Published.Preconditions,evidence.Published.Suggestion
        }
        f.Review = "UNREVIEWED"
		f.Verification = "UNVERIFIED"
		s.r.Findings = append(s.r.Findings, f)
		if c.Disposition == "unresolved" {
			s.partial = true
			detail := strings.Join(c.Checks, ", ")
			if detail == "" {
				detail = "MODEL_REPORTED_UNCERTAINTY: " + c.Basis
			}
			s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"quality", "CANDIDATE_UNRESOLVED", c.ID + ": " + detail})
		}
	}
	return nil
}

func patchFinding(f Finding, p *ReviewPatch) Finding {
	if p == nil {
		return f
	}
	for field, text := range p.nativeFields242 {
		switch field {
		case "reason":
			f.Reason = text
		case "preconditions":
			f.Preconditions = text
		case "suggestion":
			f.Suggestion = text
		}
	}
	if p.Reason != nil {
		f.Reason = *p.Reason
	}
	if p.Preconditions != nil {
		f.Preconditions = *p.Preconditions
	}
	if p.Suggestion != nil {
		f.Suggestion = *p.Suggestion
	}
	return f
}
func applyReview(source Snapshot, records []CandidateRecord, out ReviewOutput, ref SDKReference) ([]CandidateRecord, error) {
	return applyReviewConfigured(source, records, out, ref, true)
}

func applyReviewConfigured(source Snapshot, records []CandidateRecord, out ReviewOutput, ref SDKReference, constrained bool) ([]CandidateRecord, error) {
	if out.Decisions == nil || len(out.Decisions) != len(records) {
		return nil, fmt.Errorf("REVIEW_INCOMPLETE")
	}
	out, references := resolveReviewReferences(source, records, out, "candidate_review")
	returnTopics := validatedReturnTopics191(source, out.SourceReturnDecisions)
	byID := map[string]ReviewDecision{}
	for _, d := range out.Decisions {
		if _, ok := byID[d.ID]; ok {
			return nil, fmt.Errorf("REVIEW_DUPLICATE_ID")
		}
		if strings.TrimSpace(d.ID) == "" || (strings.TrimSpace(d.Basis) == "" && d.SourceBasis242 == "") || len(d.Basis) > 7200 {
			return nil, fmt.Errorf("REVIEW_TEXT_INVALID")
		}
		switch d.Disposition {
		case "revise":
			if d.Patch == nil {
				return nil, fmt.Errorf("REVIEW_PATCH_REQUIRED")
			}
			n := len(d.Patch.SourceFields242)
			for _, v := range []*string{d.Patch.Reason, d.Patch.Preconditions, d.Patch.Suggestion} {
				if v != nil {
					n++
					if strings.TrimSpace(*v) == "" || len(*v) > 7200 {
						return nil, fmt.Errorf("REVIEW_PATCH_TEXT_INVALID")
					}
				}
			}
			if n == 0 {
				return nil, fmt.Errorf("REVIEW_EMPTY_PATCH")
			}
		case "accept", "withdraw", "unresolved":
			if d.Patch != nil {
				return nil, fmt.Errorf("REVIEW_UNEXPECTED_PATCH")
			}
		default:
			return nil, fmt.Errorf("REVIEW_DISPOSITION_INVALID")
		}
		byID[d.ID] = d
	}
	updated := make([]CandidateRecord, len(records))
	copy(updated, records)
	for i, c := range updated {
		d, ok := byID[c.ID]
		if !ok {
			return nil, fmt.Errorf("REVIEW_FOREIGN_OR_MISSING_ID")
		}
		if c.Draft.Category == "" {
			c.Draft = c.Original
		}
		updated[i].Draft = c.Draft
		updated[i].InitialChecks = append([]string{}, c.Checks...)
		rawDecision := d
		materialization, templateErrors := materializeSourceFields242(source, c.Draft, &rawDecision)
		updated[i].SourceFields242 = materialization
		updated[i].SourceFieldErrors242 = templateErrors
		updated[i].Proposal = &rawDecision
		updated[i].HelperContextR06 = helperContextForFindingR06(source, c.Draft)
		updated[i].FunctionContractR05 = functionContractForFindingR05(source, c.Draft)
		d = rawDecision
		if text := sourceFieldBindingText242(materialization, "basis"); text != "" {
			d.Basis = text
		}
		updated[i].PreconditionBinding = nil
		updated[i].SDKPreconditionBinding = nil
		updated[i].EnvironmentConditions241 = nil
		updated[i].SuccessConditions240 = nil
		updated[i].NativeReportBinding = nil
		updated[i].ResponseCoverageBindings = nil
		updated[i].ResponseEditScopeBindings = nil
		updated[i].ReferenceBinding = nil
		updated[i].RangeAdviceProofs206 = nil
		updated[i].NumericSDKEffects206 = nil
		updated[i].SDKOutcomeBindings207 = nil
		updated[i].SourceOrder208 = nil
		updated[i].NativeAdviceDomain208 = nil
		updated[i].IdentityRoles241 = identityRoles241(source, patchFinding(c.Draft, d.Patch))
		updated[i].CallbackSDKBindingR03 = callbackSDKBindingR03(source, patchFinding(c.Draft, d.Patch))
		updated[i].SDKErrorEffects211 = sdkErrorEffectWitnesses211(source, patchFinding(c.Draft, d.Patch), d.Basis)
		updated[i].IdentityLiteralChanges213 = identityLiteralWitnesses213(source, patchFinding(c.Draft, d.Patch))
		updated[i].RuntimeAssumptions214 = runtimeAssumptionWitnesses214(source, patchFinding(c.Draft, d.Patch), d.Basis)
		updated[i].StringAdvice236 = stringAdviceWitnesses236(source, patchFinding(c.Draft, d.Patch), d.Basis)
		updated[i].SourceSDKEffects216 = sourceSDKEffectWitnesses216(source, patchFinding(c.Draft, d.Patch), d.Basis)
		updated[i].AdviceCallReferences = adviceCallReferenceWitnesses(source, patchFinding(c.Draft, d.Patch))
		updated[i].AdviceDeletedGlobals = adviceDeletedGlobalWitnesses(source, patchFinding(c.Draft, d.Patch))
		updated[i].LocalStringProof = sourceLocalStringProof(source, c.Draft)
		updated[i].AssumedSDKScenario222 = assumedSDKScenario222(source, patchFinding(c.Draft, d.Patch))
		updated[i].SemanticGuards218 = semanticGuardWitnesses218(source, patchFinding(c.Draft, d.Patch), d.Basis)
		updated[i].EnvironmentNormalization216 = environmentNormalizationWitnesses216(source, patchFinding(c.Draft, d.Patch), d.Basis)
		if reference, ok := references[c.ID]; ok {
			updated[i].ReferenceBinding = &reference
		}
		updated[i].Disposition = d.Disposition
		updated[i].Basis = d.Basis
		updated[i].WriteErrorForwarding = writeErrorForwardFacts(source, c.Draft)
		updated[i].ResponsePayloads = responsePayloadsForFinding(source, c.Draft)
		if constrained {
			updated[i].DecisionConstraints = decisionConstraints(source, c.Draft)
		}
		if d.Disposition == "withdraw" {
			updated[i].Checks = []string{}
		}
		if d.Disposition == "accept" || d.Disposition == "revise" {
			f := patchFinding(c.Draft, d.Patch)
			updated[i].RangeAdviceProofs206 = rangeAdviceWitnesses206(source, f, d.Basis)
			updated[i].NumericSDKEffects206 = numericSDKEffectWitnesses206(source, f, d.Basis)
			updated[i].SDKOutcomeBindings207 = sdkOutcomeBindings207(source, f)
			updated[i].SourceOrder208 = sourceOrderWitnesses208(source, f, d.Basis)
			updated[i].NativeAdviceDomain208 = nativeAdviceDomainWitnesses208(source, f, d.Basis)
			for _, flow := range responsePayloadsForFinding(source, f) {
				updated[i].ResponseEditScopeBindings = append(updated[i].ResponseEditScopeBindings, responseEditScopeBindings191(source, flow, f.Suggestion)...)
			}
			binding, sequenceChecks := bindSequencePreconditions(source, f, d)
			if binding != nil {
				f.Preconditions = binding.Text
				updated[i].PreconditionBinding = binding
			}
			if sdkBinding := sdkSuccessPreconditions195(source, f); sdkBinding != nil {
				f.Preconditions = sdkBinding.Text
				updated[i].SDKPreconditionBinding = sdkBinding
			}
			if binding := sourceSuccessBinding240(source, f); binding != nil {
				f.Preconditions = binding.Text
				updated[i].SuccessConditions240 = binding
			}
			if binding := environmentBinding241(source, f); binding != nil {
				updated[i].EnvironmentConditions241 = binding
				f.Preconditions = binding.Text
			}
			updated[i].Checks = candidateChecks(source, f, ref)
            if inappropriateFloatAdvice(c.Original, f, d.Basis) {
                updated[i].Checks = append(updated[i].Checks, "INTEGER_PARSE_FLOAT_ADVICE_UNSUPPORTED")
            }
			updated[i].Checks = append(updated[i].Checks, checkedRulePatch(source, c.Original, d.Patch, ref)...)
			for _, failure := range identityRoleFailures241(source, f, d.Basis) {
				updated[i].Checks = append(updated[i].Checks, failure.Check)
			}
			for _, failure := range successConditionFailures240(source, f) {
				updated[i].Checks = append(updated[i].Checks, failure.Check)
			}
			for _, w := range stringAdviceWitnesses236(source, f, d.Basis) {
				if w.Field == "basis" && w.Check != "" {
					updated[i].Checks = append(updated[i].Checks, w.Check)
				}
			}
			for _, failure := range semanticGuardFailures218(source, f, d.Basis) {
				present := false
				for _, check := range updated[i].Checks {
					present = present || check == failure.Check
				}
				if !present {
					updated[i].Checks = append(updated[i].Checks, failure.Check)
				}
			}
			// Effect dependencies are relational: the reviewer basis must see
			// the proposed final preconditions, including this decision's patch.
			basisEffect := f
			basisEffect.Reason = ""
			for _, failure := range sourceSDKDependencyFailures216(source, basisEffect, d.Basis) {
				updated[i].Checks = append(updated[i].Checks, failure.Check)
			}
			for _, dependency := range numericSDKEffectWitnesses206(source, f, d.Basis) {
				if dependency.Field == "basis" {
					updated[i].Checks = append(updated[i].Checks, dependency.Check)
				}
			}
			updated[i].Checks = append(updated[i].Checks, sequenceChecks...)
			updated[i].Checks = append(updated[i].Checks, transferPostTextChecks(source, f)...)
			if source.legacySemanticBounds || source.legacyReviewBounds || source.legacyDomainReview {
				updated[i].Checks = append(updated[i].Checks, legacyReviewConclusionChecks(f, d)...)
			} else {
				updated[i].Checks = append(updated[i].Checks, reviewConclusionChecks(f, d)...)
			}
			updated[i].Checks = append(updated[i].Checks, semanticReviewChecks(source, f, d)...)
			if constrained {
				for _, failure := range stateSuccessFieldFailures(source, f, d.Basis) {
					updated[i].Checks = append(updated[i].Checks, failure.Check)
				}
			}
			for _, failure := range emptyValueFieldFailures(source, f, d.Basis) {
				updated[i].Checks = append(updated[i].Checks, failure.Check)
			}
		}
		if withdrawalAffirmsFinding(c.Draft, d) {
			updated[i].Checks = append(updated[i].Checks, withdrawalPolarityCheck)
		}
		if d.Disposition == "withdraw" && hasAuthorityConflict(source.storeRolePaths, c.Original) {
			updated[i].Checks = append(updated[i].Checks, authorityWithdrawalCheck)
		}
		if constrained && d.Disposition == "withdraw" {
			for _, constraint := range updated[i].DecisionConstraints {
				if constraint.Kind == "forbidden_identity_reaches_write_path" {
					updated[i].Checks = append(updated[i].Checks, "CALLER_WITHDRAWAL_CONTRADICTS_SOURCE_COUNTEREXAMPLE")
				}
			}
		}
		// A reviewer rationale is another claim, not independent proof.
		for _, failure := range claimEvidenceFieldFailures203(source, c.Draft, d.Basis) {
			if failure.Field == "basis" {
				updated[i].Checks = append(updated[i].Checks, failure.Check)
			}
		}
		for _, failure := range identityAdviceFieldFailures200(source, c.Draft, d.Basis) {
			if failure.Field == "basis" {
				updated[i].Checks = append(updated[i].Checks, failure.Check)
			}
		}
		for _, failure := range identityReferenceFieldFailures201(source, c.Draft, d.Basis) {
			if failure.Field == "basis" {
				updated[i].Checks = append(updated[i].Checks, failure.Check)
			}
		}
		for _, failure := range identityPredicateFieldFailures202(source, c.Draft, d.Basis) {
			if failure.Field == "basis" {
				updated[i].Checks = append(updated[i].Checks, failure.Check)
			}
		}
		basis := c.Draft
		basis.Reason, basis.Preconditions, basis.Suggestion = d.Basis, "", ""
		if _, bound := checkedWriteForReview(source, c.Draft); bound && deniesCheckedWrite(d.Basis) {
			updated[i].Checks = append(updated[i].Checks, checkedWriteContradiction)
		}
		if local, bound := localScopeForCandidate(source, c.Draft); bound && positsLocalAsPackageVariable(local, d.Basis) {
			updated[i].Checks = append(updated[i].Checks, localPackageScopeCheck)
		}
		updated[i].Checks = append(updated[i].Checks, factualChecks(source, basis)...)
		updated[i].Checks = append(updated[i].Checks, sdkTextChecks(source, d.Basis, ref)...)
		for _, failure := range responsePayloadFieldFailures(source, c.Draft, d.Basis) {
			if failure.Field == "basis" {
				updated[i].Checks = append(updated[i].Checks, failure.Check)
			}
		}
		for _, failure := range sourceReturnFieldFailures(source, c.Draft, d.Basis) {
			if failure.Field == "basis" {
				updated[i].Checks = append(updated[i].Checks, failure.Check)
			}
		}
		// The legacy standalone-basis view deliberately has no preconditions.
		// Do not reuse it for216 dependencies on other final finding fields.
		basisSource := source
		basisSource.sourceDependencies216 = false
		basisSource.semanticGuards218 = false
		for _, failure := range reviewBoundFieldFailures(basisSource, basis, "") {
			updated[i].Checks = append(updated[i].Checks, failure.Check)
		}
		if d.Disposition == "accept" || d.Disposition == "revise" {
			transferBasis := patchFinding(c.Draft, d.Patch)
			transferBasis.Reason = d.Basis
			updated[i].Checks = append(updated[i].Checks, transferTextChecks(source, transferBasis)...)
			updated[i].Checks = append(updated[i].Checks, transferPostTextChecks(source, transferBasis)...)
		}
		for _, failure := range sourceRepairFieldFailures242(source, patchFinding(c.Draft, d.Patch), d.Basis) {
			// Withdrawal retains the old draft as history, not as actionable advice.
			// Still verify the new rationale and the source/claim constraints below.
			if d.Disposition == "withdraw" && failure.Field != "basis" {
				continue
			}
			updated[i].Checks = append(updated[i].Checks, failure.Check)
		}
		updated[i].Checks = append(updated[i].Checks, templateErrors...)
		claimChecks, claimStatus := verifyEvidenceClaims(source, c.Draft, d)
		if d.Disposition == "withdraw" && len(d.Claims) == 0 && len(claimChecks) > 0 {
			onlyMissing := true
			for _, check := range claimChecks {
				if !strings.HasPrefix(check, "REQUIRED_SOURCE_CLAIM_MISSING:") {
					onlyMissing = false
				}
			}
			if onlyMissing {
				if witness := hostSafeWithdrawalWitness(source, c.Draft); len(witness) > 0 {
					proofDecision := d
					proofDecision.Claims = witness
					proofChecks, _ := verifyEvidenceClaims(source, c.Draft, proofDecision)
					if len(proofChecks) == 0 {
						updated[i].HostClaims = witness
						updated[i].HostClaimActor = "HOST_SOURCE_VERIFIER"
						updated[i].HostClaimPolicy = HostWithdrawalProofVersion
						claimChecks = nil
						claimStatus = "VERIFIED_HOST_WITHDRAWAL_WITNESS"
					}
				}
			}
		}
		updated[i].ClaimsStatus = claimStatus
		updated[i].Checks = append(updated[i].Checks, claimChecks...)
		transferChecks, transferStatus := verifyTransferClaims(source, c.Draft, d)
		updated[i].TransferClaimsStatus = transferStatus
		updated[i].Checks = append(updated[i].Checks, transferChecks...)
		onlyPolarity := len(updated[i].Checks) > 0
		for _, check := range updated[i].Checks {
			onlyPolarity = onlyPolarity && (strings.HasPrefix(check, "REVIEW_CONCLUSION_CONTRADICTS_ACCEPT:") || check == "REVIEW_RISK_DISPOSITION_CONTRADICTS_EXCLUSION")
		}
		if onlyPolarity {
			if witness := diagnosticTimeWitness(source, c.Draft); witness != nil {
				updated[i].HostDecision = witness
				updated[i].Disposition = "withdraw"
				updated[i].Checks = []string{}
			}
		}
		if d.Disposition == "accept" || d.Disposition == "revise" {
			updated[i].Checks = filterLegacyTransferNoWrap(source, patchFinding(c.Draft, d.Patch), updated[i].Checks)
			updated[i].Checks, updated[i].ResponseCoverageBindings = composeResponseCoverage191(source, c.ID, patchFinding(c.Draft, d.Patch), updated[i].Checks, returnTopics)
		}
		if len(updated[i].Checks) > 0 && d.Disposition != "unresolved" {
			updated[i].Disposition = "unresolved"
			for _, check := range updated[i].Checks {
				if check == withdrawalPolarityCheck {
					updated[i].Basis = "本次撤回理由仍判定同类风险成立，撤回依据待复核。"
				}
			}
			updated[i].PreconditionBinding = nil
			updated[i].SDKPreconditionBinding = nil
		}
		resolveNumericInit(source, &updated[i])
		if w := closedFlowFor211(source, c.Draft); w != nil {
			applyClosedFlow211(&updated[i], w)
		}
	}
	updated = applyAdviceDependencies192(source, updated)
	for i := range updated {
		if updated[i].Disposition == "unresolved" || updated[i].Disposition == "withdraw" {
			updated[i].SDKPreconditionBinding = nil
			updated[i].EnvironmentConditions241 = nil
			updated[i].SuccessConditions240 = nil
		}
	}
	return updated, nil
}

func qualityStage(ctx context.Context, s *unifiedSession) error {
	if len(s.packages) != 0 {
		err := s.packageStep(ctx, qualityStage)
		s.finishPackageAudit()
		if err != nil {
			return err
		}
	}
	// Keep model proposals in Candidates. The final finding carries the proven
	// source continuation conditions and is bound after this substitution.
	if usesObjectRoleReasons(s.r.RulesetVersion) && len(s.r.Quality.Packages) == 0 {
                retainObjectRoleReasons(s.scan, &s.r)
            }
            storeRolePreconditions := storeRoleSourcePreconditions(s.scan)
	for i, finding := range s.r.Findings {
		if text := storeRolePreconditions[FindingID(finding)]; text != "" {
			s.r.Findings[i].Preconditions = text
		}
	}
	if len(s.packages) == 0 { attachSourceRepairs(s.source, &s.r) }
	s.r.Quality.EffectScopePolicy = EffectScopePolicy
	s.r.Quality.EffectScopes = nil
	for _, f := range s.r.Findings {
		s.r.Quality.EffectScopes = append(s.r.Quality.EffectScopes, sourceEffectScope(s.source, f))
	}
	// Preserve the deployed registry's wire enum; detailed unified workflow status
	// lives in Quality.Execution and does not imply semantic or fix approval.
	s.r.AnalysisStatus = "PATTERN_SCAN_COMPLETE"
	s.r.Quality.Execution = "COMPLETE"
	if s.partial {
		s.r.AnalysisStatus = "PARTIAL"
		s.r.Quality.Execution = "PARTIAL"
	}
	if s.q.Model.Kind == "off" || s.q.Model.Kind == "" {
		s.r.AnalysisStatus = "PATTERN_SCAN_COMPLETE"
		s.r.Quality.Execution = "RULES_ONLY"
	}
	if s.q.Model.Kind == "mock" {
		s.r.AnalysisStatus = "MOCK_AI"
		s.r.Quality.Execution = "MOCK"
	}
	if s.partial {
		s.r.AnalysisStatus = "PARTIAL"
		s.r.Quality.Execution = "PARTIAL"
	}
	if err := s.verifySessionEffectScopes(); err != nil {
		return err
	}
	SetAlerts(&s.r)
	// Model review never changes human review or fix-verification state.
	s.r.Gate = "REVIEW_REQUIRED"
	return nil
}
