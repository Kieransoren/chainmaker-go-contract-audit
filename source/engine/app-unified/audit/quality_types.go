package audit

type QualityReport struct {
	ScopedDiscoveryProtocol string `json:"scoped_discovery_protocol,omitempty"`
	IndexedDiscovery []IndexedDiscoveryDisposition `json:"indexed_discovery,omitempty"`
	DiscoveryDismissals []DiscoverySourceDismissal `json:"host_discovery_dismissals,omitempty"`
	ObjectRoleEchoes []ObjectRoleEcho `json:"object_role_echoes,omitempty"`
	ScopedSecurityReviews []ScopedSecurityReview       `json:"scoped_security_reviews,omitempty"`
	DiscoveryPackets      []DiscoveryPacketReceipt     `json:"discovery_packets,omitempty"`
	Packages              []PackageAudit               `json:"packages,omitempty"`
	SecurityPaths         []SecurityPath               `json:"security_paths,omitempty"`
	Recovery              *WorkflowRecovery            `json:"recovery,omitempty"`
	EffectScopePolicy     string                       `json:"effect_scope_policy,omitempty"`
	EffectScopes          []*EffectScope               `json:"host_effect_scopes,omitempty"`
	HostSourceRepair244   *HostSourceRepairTrace244    `json:"host_source_repair244,omitempty"`
	BusinessRepair227     *BusinessRepairTrace227      `json:"business_review_repair227,omitempty"`
	ImplementationGaps222 *SourceImplementationGaps222 `json:"source_implementation_gaps,omitempty"`
	ClosedFlows211        *ClosedFlowAnalysis211       `json:"source_closed_value_flows,omitempty"`
	NativeStages196       *NativeStageAnalysis196      `json:"source_native_transfer_stages,omitempty"`
	SDKSuccessPaths       *SDKSuccessPathAnalysis194   `json:"source_sdk_success_paths,omitempty"`
	ResponsePredicates    []ResponsePredicateFact192   `json:"source_response_predicates,omitempty"`
	ResponseEvents        []ResponseEventTrace189      `json:"source_response_event_traces,omitempty"`
	SourceReturns         []SourceReturnCheck          `json:"source_return_checks,omitempty"`
	ResponsePayloads      []ResponsePayloadFlowFact    `json:"response_payload_flows,omitempty"`
	PromptDigestScope     string                       `json:"prompt_digest_scope,omitempty"`
	InitialFieldPlans     map[string]RepairFieldPlan   `json:"initial_review_field_plans,omitempty"`
	EvidenceBindings      []DiscoveryEvidenceBinding   `json:"host_discovery_evidence_bindings,omitempty"`
	ReviewRepair          *ReviewRepairTrace           `json:"review_repair,omitempty"`
	Version               string                       `json:"version"`
	Execution             string                       `json:"execution"`
	Semantics             string                       `json:"semantics"`
	FixVerification       string                       `json:"fix_verification"`
	Stages                []QualityStage               `json:"stages"`
	Candidates            []CandidateRecord            `json:"candidates"`
	RejectedModel         []ModelFinding               `json:"rejected_model_candidates,omitempty"`
	Calls                 []QualityCall                `json:"calls"`
	SDK                   SDKReference                 `json:"sdk"`
	Runtime               string                       `json:"runtime"`
	SourceExecuted        bool                         `json:"source_executed"`
	StaticOverflow        int                          `json:"static_overflow,omitempty"`
	FullStaticSHA         string                       `json:"full_static_sha256,omitempty"`
	Observations          []SourceObservation          `json:"source_observations"`
	CallerChecks          []CallerPolicyCheck          `json:"caller_policy_checks,omitempty"`
	SourceFacts           *SourceFacts                 `json:"source_facts,omitempty"`
	BusinessChecks        []BusinessCheck              `json:"business_checks,omitempty"`
	HelperInspections     []ReplayHelperInspection     `json:"business_helper_inspections,omitempty"`
	AuditScope            []ScopeAssessment            `json:"audit_scope,omitempty"`
	TransferTopics        []TransferTopicCheck         `json:"transfer_topic_checks,omitempty"`
}
type QualityStage struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	DurationMS int64  `json:"duration_ms"`
}
type QualityCall struct {
	EvidenceProtocol string `json:"evidence_protocol,omitempty"`
	PackageDirectory    string                   `json:"package_directory,omitempty"`
	InputContextBytes   int                      `json:"input_context_bytes,omitempty"`
	InputContextLimit   int                      `json:"input_context_limit_bytes,omitempty"`
	ContextCompaction   *ReviewContextCompaction `json:"review_context_compaction,omitempty"`
	DiscoveryCompaction *ReviewContextCompaction `json:"discovery_context_compaction,omitempty"`
	Replay              *RecoveryReplay          `json:"checkpoint_replay,omitempty"`
	PromptSHA           string                   `json:"prompt_sha256,omitempty"`
	Stage               string                   `json:"stage"`
	Usage               Usage                    `json:"usage"`
	Error               string                   `json:"error,omitempty"`
	RawOutput           string                   `json:"raw_output,omitempty"`
	RequestSHA          string                   `json:"request_sha256,omitempty"`
	ClaimRouting        *ClaimRoutingWitness     `json:"host_claim_routing,omitempty"`
	ReviewMetadata      *ReviewMetadataWitness   `json:"host_review_metadata,omitempty"`
}
type CandidateRecord struct {
    IntegerOrder *integerOrderPublication `json:"host_integer_order_publication,omitempty"`
	NumericInit *NumericInitProof `json:"numeric_init,omitempty"`
	LocalStringProof            *LocalStringProof                    `json:"host_local_string_paths,omitempty"`
	AdviceDeletedGlobals        []AdviceDeletedGlobalWitness         `json:"host_advice_deleted_global_references,omitempty"`
	AdviceCallReferences        []AdviceCallReferenceWitness         `json:"host_advice_call_references,omitempty"`
	HelperContextR06            *HelperContextR06                    `json:"host_helper_context_r06,omitempty"`
	FunctionContractR05         *FunctionContractR05                 `json:"host_function_contract_r05,omitempty"`
	CallbackSDKBindingR03       *CallbackSDKBindingR03               `json:"host_callback_sdk_binding_r03,omitempty"`
	HostSourceDecision244       *ReviewDecision                      `json:"host_effective_field_decision244,omitempty"`
	SourceFields242             *SourceFieldMaterialization242       `json:"host_source_field_materialization242,omitempty"`
	SourceFieldErrors242        []string                             `json:"source_field_errors242,omitempty"`
	EnvironmentConditions241    *EnvironmentBinding241               `json:"host_environment_condition241,omitempty"`
	IdentityRoles241            *IdentityRoles241                    `json:"host_original_identity_roles241,omitempty"`
	SuccessConditions240        *SuccessConditionBinding240          `json:"host_source_success_conditions240,omitempty"`
	StringAdvice236             []StringAdviceWitness236             `json:"host_string_advice236,omitempty"`
	AssumedSDKScenario222       *AssumedSDKScenario222               `json:"host_assumed_sdk_scenario,omitempty"`
	SemanticGuards218           []SemanticGuardWitness218            `json:"host_source_semantic_obligations,omitempty"`
	EnvironmentNormalization216 []EnvironmentNormalizationWitness216 `json:"host_environment_normalization_countermodels,omitempty"`
	SourceSDKEffects216         []SourceSDKEffectWitness216          `json:"host_source_sdk_effect_dependencies,omitempty"`
	RuntimeAssumptions214       []RuntimeAssumptionWitness214        `json:"host_unproved_runtime_assumptions,omitempty"`
	IdentityLiteralChanges213   []IdentityLiteralWitness213          `json:"host_identity_literal_changes,omitempty"`
	SDKErrorEffects211          []SDKErrorEffectWitness211           `json:"host_sdk_error_effect_counterexamples,omitempty"`
	ClosedFlow211               *ClosedFlowWitness211                `json:"host_closed_value_flow,omitempty"`
	ClosedFlowChecks211         []string                             `json:"host_closed_flow_rejected_checks,omitempty"`
	SourceOrder208              []SourceOrderWitness208              `json:"host_source_order_counterexamples,omitempty"`
	NativeAdviceDomain208       []NativeAdviceDomainWitness208       `json:"host_delete_increment_advice_counterexamples,omitempty"`
	SDKOutcomeBindings207       []SDKOutcomeBinding207               `json:"host_sdk_outcome_assumptions,omitempty"`
	RangeAdviceProofs206        []RangeAdviceWitness206              `json:"host_range_advice_proofs,omitempty"`
	NumericSDKEffects206        []NumericSDKEffectWitness206         `json:"host_numeric_sdk_effect_dependencies,omitempty"`
	NativeReportBinding         *NativeReportBinding198              `json:"host_native_arithmetic_report,omitempty"`
	SDKPreconditionBinding      *SDKSuccessPreconditionBinding195    `json:"host_sdk_success_preconditions,omitempty"`
	AdviceDependencyBindings    []AdviceDependencyBinding192         `json:"advice_dependency_bindings,omitempty"`
	ResponseCoverageBindings    []ResponseCoverageBinding191         `json:"response_coverage_bindings,omitempty"`
	ResponseEditScopeBindings   []ResponseEditScopeBinding191        `json:"response_edit_scope_bindings,omitempty"`
	ResponsePayloads            []ResponsePayloadFlowFact            `json:"source_response_payload_flows,omitempty"`
	PreconditionBinding         *PreconditionBinding                 `json:"precondition_binding,omitempty"`
	WriteErrorForwarding        []WriteErrorForwardFact              `json:"source_write_error_forwarding,omitempty"`
	ReferenceBinding            *ReviewReferenceBinding              `json:"host_reference_binding,omitempty"`
	DecisionConstraints         []ReviewDecisionConstraint           `json:"source_decision_constraints,omitempty"`
	ID                          string                               `json:"candidate_id"`
	Original                    Finding                              `json:"original"`
	Draft                       Finding                              `json:"draft"`
	Disposition                 string                               `json:"disposition"`
	Basis                       string                               `json:"basis"`
	Checks                      []string                             `json:"checks"`
	InitialChecks               []string                             `json:"initial_checks,omitempty"`
	Proposal                    *ReviewDecision                      `json:"model_proposal,omitempty"`
	ClaimsStatus                string                               `json:"claims_status,omitempty"`
	HostClaims                  []EvidenceClaim                      `json:"host_claims,omitempty"`
	HostClaimActor              string                               `json:"host_claim_actor,omitempty"`
	HostClaimPolicy             string                               `json:"host_claim_policy,omitempty"`
	HostDecision                *HostDecisionWitness                 `json:"host_decision,omitempty"`
	TransferClaimsStatus        string                               `json:"transfer_claims_status,omitempty"`
	ProposalSchemaActor         string                               `json:"proposal_schema_actor,omitempty"`
}
type ReviewDecision struct {
	SourceBasis242    string          `json:"source_basis242,omitempty"`
	PreconditionCases []string        `json:"precondition_cases,omitempty"`
	ID                string          `json:"candidate_id"`
	Disposition       string          `json:"disposition"`
	Basis             string          `json:"basis"`
	Patch             *ReviewPatch    `json:"patch,omitempty"`
	Claims            []EvidenceClaim `json:"claims,omitempty"`
	TransferClaims    []TransferClaim `json:"transfer_claims,omitempty"`
}
type ReviewPatch struct {
	SourceFields242 []SourceFieldRef242 `json:"source_fields242,omitempty"`
	nativeFields242 map[string]string
	Reason          *string `json:"reason,omitempty"`
	Preconditions   *string `json:"preconditions,omitempty"`
	Suggestion      *string `json:"suggestion,omitempty"`
}
type ReviewOutput struct {
	SourceReturnDecisions  []SourceReturnDecision  `json:"return_contract_decisions,omitempty"`
	Decisions              []ReviewDecision        `json:"decisions"`
	BusinessDecisions      []BusinessDecision      `json:"business_decisions,omitempty"`
	TransferTopicDecisions []TransferTopicDecision `json:"transfer_topic_decisions,omitempty"`
}
type SDKReference struct {
	DeclaredVersion string            `json:"declared_version"`
	Status          string            `json:"status"`
	InterfaceSHA    string            `json:"interface_sha256,omitempty"`
	Methods         map[string]string `json:"methods,omitempty"`
}
