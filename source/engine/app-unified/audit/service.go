package audit

import (
	"context"
	"fmt"
	"strings"
	"time"
)

type Request struct {
	CheckpointID                                 string
	ResumeCheckpoint                             bool
	LegacyHelperContextsForEvaluation            bool
	LegacyFunctionContractsForEvaluation         bool
	LegacyReplayHelpersForEvaluation             bool
	LegacyHostSourceRepairForEvaluation          bool // private offline v243 ablation; not an HTTP DTO option
	LegacyRejectedMappingScopeForEvaluation      bool // private offline v242 comparison; not an HTTP option
	LegacySourceRepairsForEvaluation             bool
	LegacyEffectiveConditionsForEvaluation       bool
	LegacySuccessConditionsForEvaluation         bool // private original239 replay; never exposed in HTTP DTO
	LegacyReplayOriginForEvaluation              bool // private original236 provenance policy; no HTTP DTO
	LegacyStringAdviceForEvaluation              bool // private original235 expression advice policy; no HTTP DTO
	LegacyReplayMethodsForEvaluation             bool // private original234 method-read grammar; no HTTP DTO
	LegacyRuntimeLanguageForEvaluation           bool // private original233 runtime assertion language; no HTTP DTO
	LegacySourceContractsForEvaluation           bool // private original232 review/prose contracts; no HTTP DTO
	LegacyNumericGuardFormsForEvaluation         bool // private original231 guard grammar; no HTTP DTO
	LegacyMarkerReplacementForEvaluation         bool // private original230 prose call roles; no HTTP DTO
	LegacyBusinessInputPreservationForEvaluation bool // private original229 advice policy; no HTTP DTO
	LegacyBusinessFieldRepairForEvaluation       bool // private original228 protocol; no HTTP DTO
	LegacyBusinessRepairNamespaceForEvaluation   bool // private original227 repair protocol; no HTTP DTO
	LegacyBusinessQualityForEvaluation           bool // private original226 prose/repair policy; no HTTP DTO
	DisableBusinessRepairForEvaluation           bool // private quality-gate-only experiment
	LegacyReplayCoverageForEvaluation            bool // private original225 replay subset/diagnostics; never HTTP exposed
	LegacyNumericValueChangeForEvaluation        bool // private original224 proof vocabulary; never HTTP exposed
	// Private original223 error-location policy for offline comparison; no HTTP DTO exposes it.
	LegacyForwardingCriticismForEvaluation     bool
	LegacyRejectedExampleScopeForEvaluation    bool // private original222 numeric-list scope; never in HTTP DTO
	LegacyClaimScopeForEvaluation              bool // private original219 claim scope, never HTTP exposed
	LegacyClaimCompositionForEvaluation        bool // private original218 proof/field composition, never HTTP exposed
	LegacySemanticGuardsForEvaluation          bool // private original217 field guards, never HTTP exposed
	LegacySourceFixesForEvaluation             bool // private original216 SDK mentions/map grammar, never HTTP exposed
	LegacySourceDependenciesForEvaluation      bool // private original215 source dependencies; never HTTP exposed
	LegacyRuntimePolarityForEvaluation         bool // private original214 criticism scope, never HTTP exposed
	LegacyRuntimeAssertionsForEvaluation       bool // private original213 runtime assumptions; never HTTP exposed
	LegacyIdentityLiteralsForEvaluation        bool // private original212 suggestion gate, never HTTP exposed
	LegacyClosedBindingsForEvaluation          bool // private original211 proof grammar, never HTTP exposed
	LegacyClosedFlowsForEvaluation             bool // original210 flow and field gates, private offline replay
	LegacyInputMetadataForEvaluation           bool // exact209 guard; private offline replay
	LegacyModelTransportForEvaluation          bool // original208 lifecycle/diagnostics; private offline replay
	LegacyFieldSemanticsForEvaluation          bool // exact207 field checks; private offline replay only
	LegacyOutcomeScopesForEvaluation           bool // exact206 outcome/polarity/scoping; private offline replay only
	LegacyAdviceToolsForEvaluation             bool // exact205 gates/context; never in HTTP DTO
	LegacyContentPolarityForEvaluation         bool // exact204 language checks; private offline replay only
	LegacyClaimSemanticsForEvaluation          bool // exact203 semantics; private offline replay only
	LegacyClaimEvidenceForEvaluation           bool // exact202 field checks/context; private offline replay only
	LegacyIdentityPredicatesForEvaluation      bool // exact original201 predicate checks/context; not in HTTP DTO
	LegacyIdentityReferencesForEvaluation      bool // exact original200 reference checks/context; not in HTTP DTO
	LegacyIdentityAdviceForEvaluation          bool // exact original199 advice-validation policy; not in HTTP DTO
	LegacySemanticBoundsForEvaluation          bool
	LegacyScopedTextForEvaluation              bool
	LegacyStringSequenceForEvaluation          bool
	LegacySequenceProtocolForEvaluation        bool
	LegacyAttributedCorrectionForEvaluation    bool
	LegacySourceFocusedBasisForEvaluation      bool
	LegacyAdviceNegationForEvaluation          bool
	LegacyResponseStringSequencesForEvaluation bool
	LegacyResponsePayloadsForEvaluation        bool
	LegacySourceReturnContractsForEvaluation   bool
	LegacyReturnAdviceForEvaluation            bool
	LegacyResponseExplanationsForEvaluation    bool
	LegacyReturnTopicQualityForEvaluation      bool
	LegacyResponseCompositionForEvaluation     bool
	LegacyResponsePredicatesForEvaluation      bool
	LegacyGatePrecisionForEvaluation           bool
	LegacySDKSuccessPathsForEvaluation         bool // offline original193 replay; not in HTTP DTO
	LegacySDKPreconditionsForEvaluation        bool // offline original194 behavior; not in HTTP DTO
	LegacyNativeStagesForEvaluation            bool // offline original195 context; not in HTTP DTO
	LegacyReviewBindingRecoveryForEvaluation   bool // offline original196 rejection policy; not in HTTP DTO
	LegacyNativeReportForEvaluation            bool // offline original197 report text; not in HTTP DTO
	LegacyReviewBoundsForEvaluation            bool
	LegacyLanguageValidationForEvaluation      bool
	LegacyDomainReviewForEvaluation            bool
	DisableInitialFieldPlanForEvaluation       bool
	LegacyHostValidationForEvaluation          bool
	DisableDecisionConstraintsForEvaluation    bool
	// Exact historical replay only; not part of the HTTP request DTO.
	DisableDiscoveryEvidenceBindingForEvaluation bool
	LegacyRepairFieldPlanForEvaluation           bool
	Path                                         string
	Project                                      string
	Version                                      string
	Parent                                       string
	Mode                                         string
	Model                                        ModelConfig
	// Internal ablation only. The HTTP DTO does not expose this switch.
	DisableCallerToolsForEvaluation bool
	// Offline paired replay only; the HTTP DTO does not expose this switch.
	DisableScopedObligationsForEvaluation bool
	// Offline replay of v1.6.2 input only; not exposed by the HTTP DTO.
	DisableTransferLanguageHintsForEvaluation bool
	LegacyTransferLanguageHintsForEvaluation  bool
	LegacyTransferBranchPacketsForEvaluation  bool
	DisableReviewRepairForEvaluation          bool
	DisableDiscoveryEvidencePoolForEvaluation bool // paired offline measurement; not exposed by CLI or Web
}

func Run(ctx context.Context, store Store, q Request) (Report, error) {
	if e := validateRecoveryRequest(q); e != nil {
		return Report{}, e
	}
	if q.Model.Kind == "live" {
		q.Model.structuredInput210 = !q.LegacyInputMetadataForEvaluation
		q.Model.transport209 = !q.LegacyModelTransportForEvaluation
	}
	if q.Mode == "audit" {
		return runUnified(ctx, store, q, callQualityJSON)
	}
	r := Report{ID: NewID(), Schema: SchemaVersion, Revision: 1, Parent: q.Parent, Project: q.Project, BusinessVersion: q.Version, GeneratedAt: Now(), Engine: EngineVersion, RulesetID: "chainmaker-go", RulesetVersion: RuleVersion, RuleDigest: RuleDigest(), PromptDigest: Hash([]byte(Prompt)), Mode: q.Mode, AIStatus: "OFF", Coverage: []RuleCoverage{}, Findings: []Finding{}, Alerts: []Alert{}, Diagnostics: []Diagnostic{}, Reviews: []Review{}, Timings: map[string]int64{}}
	if q.Mode == "" {
		q.Mode = "rule"
		r.Mode = q.Mode
	}
	if q.Mode != "rule" && q.Mode != "llm" && q.Mode != "hybrid" && q.Mode != "assist" {
		return r, fmt.Errorf("invalid mode")
	}
	if q.Project == "" || len(q.Project) > 128 || len(q.Version) > 64 {
		return r, fmt.Errorf("project required, labels too long")
	}
	if q.Model.ProviderLabel == "deepseek-official" && q.Mode != "assist" {
		return r, fmt.Errorf("DEEPSEEK_ASSIST_ONLY")
	}
	r.EngineDigest = EngineDigest()
	r.DeliveryBuild = DeliveryBuild
	if q.Mode == "assist" {
		r.PromptDigest = Hash([]byte(ExplanationPrompt))
		q.Model.ExplainOnly = true
	}
	if q.Parent != "" {
		if _, _, err := store.Load(q.Parent); err != nil {
			return r, fmt.Errorf("parent report not found")
		}
	}
	start := time.Now()
	source, err := SnapshotDir(q.Path)
	if err != nil {
		return r, err
	}
	r.SourceDigest = source.Digest
	r.Manifest = source.Manifest
	r.Timings["snapshot"] = time.Since(start).Milliseconds()
	if err = checkGoLineBudget(source); err != nil {
		return r, err
	}
	start = time.Now()
	scan := Scan(source)
	r.Coverage = scan.Coverage
	r.Diagnostics = append(r.Diagnostics, scan.Diagnostics...)
	r.Timings["rules"] = time.Since(start).Milliseconds()
	if q.Mode != "llm" {
		r.Findings = scan.Findings
	}
	if len(scan.Diagnostics) > 0 {
		r.AnalysisStatus = "PARTIAL"
	}
	if q.Mode == "assist" && len(scan.Findings) == 0 {
		r.AIStatus = "SKIPPED_NO_RULE_FINDINGS"
	}
	if q.Mode != "rule" && r.AIStatus != "SKIPPED_NO_RULE_FINDINGS" {
		var facts []Finding
		if q.Mode == "hybrid" || q.Mode == "assist" {
			facts = scan.Findings
		}
		if q.Model.Kind == "live" {
			if err = store.Reserve(q.Model); err != nil {
				return r, err
			}
		}
		start = time.Now()
		mr := Analyze(ctx, source, facts, q.Model)
		r.Usage = mr.Usage
		r.Timings["model"] = time.Since(start).Milliseconds()
		switch {
		case mr.Err != nil:
			r.AIStatus = "FAILED"
			r.Diagnostics = append(r.Diagnostics, Diagnostic{"model", "MODEL_FAILED", mr.Err.Error()})
		case q.Model.Kind == "mock":
			r.AIStatus = "MOCK"
		case q.Model.Kind == "live":
			r.AIStatus = "OK"
		default:
			r.AIStatus = "OFF"
		}
		if mr.Err == nil {
			valid, ds := ValidateModel(source, mr.Output)
			r.Diagnostics = append(r.Diagnostics, ds...)
			for _, v := range valid {
				merged := false
				for i, f := range r.Findings {
					matches := f.Category == v.Category && f.Evidence.File == v.Evidence.File && f.Evidence.Start < v.Evidence.End && v.Evidence.Start < f.Evidence.End
					if q.Mode == "assist" {
						matches = f.Category == v.Category && f.Evidence == v.Evidence && f.ModelExplanation == nil
					}
					if matches {
						if q.Model.Kind != "mock" && q.Mode != "assist" {
							r.Findings[i].Origin = "BOTH"
						}
						// A model opinion must not replace the rule's explanation or fix.
						r.Findings[i].ModelExplanation = &ModelFinding{Category: v.Category, Evidence: v.Evidence, Reason: v.Reason, Preconditions: v.Preconditions, Suggestion: v.Suggestion}
						status := "SOURCE_QUOTE_VERIFIED"
						if q.Mode == "assist" {
							status = "MATCHED_RULE_FACT"
						}
						r.Findings[i].ExplanationCheck = &ExplanationCheck{Evidence: status, Semantics: "UNREVIEWED", Fix: "NOT_TESTED"}
						merged = true
						break
					}
				}
				if !merged {
					if q.Mode == "assist" {
						r.Diagnostics = append(r.Diagnostics, Diagnostic{"model", "UNMATCHED_MODEL_EXPLANATION", "model candidate does not exactly match an unexplained rule finding; not added"})
					} else {
						r.Findings = append(r.Findings, v)
					}
				}
			}
			if q.Mode == "assist" {
				for _, f := range r.Findings {
					if f.ModelExplanation == nil {
						r.Diagnostics = append(r.Diagnostics, Diagnostic{"model", "MISSING_MODEL_EXPLANATION", "no accepted explanation for rule finding " + f.ID})
					}
				}
			}
		}
	}
	if r.AnalysisStatus == "" {
		r.AnalysisStatus = "PATTERN_SCAN_COMPLETE"
	}
	if r.AIStatus == "MOCK" {
		r.AnalysisStatus = "MOCK_AI"
	}
	if q.Mode != "rule" && r.AIStatus != "OK" && r.AIStatus != "MOCK" && r.AIStatus != "SKIPPED_NO_RULE_FINDINGS" {
		r.AnalysisStatus = "AI_INCOMPLETE"
	}
	if len(r.Diagnostics) > 0 {
		r.AnalysisStatus = "PARTIAL"
	}
	SetAlerts(&r)
	err = store.Save(r, source)
	return r, err
}
func SetAlerts(r *Report) {
	r.Alerts = []Alert{}
	r.Gate = "NO_FINDINGS_IN_SCOPE"
	for _, f := range r.Findings {
		if f.Review == "DISMISSED" {
			continue
		}
		p := "P2"
		if f.Severity == "High" {
			p = "P1"
		}
		r.Alerts = append(r.Alerts, Alert{r.ID + "-" + f.ID, f.ID, p, f.Review})
		r.Gate = "REVIEW_REQUIRED"
	}
	if r.AIStatus != "OK" || len(r.Diagnostics) > 0 {
		r.Gate = "REVIEW_REQUIRED"
	}
	for _, c := range r.Coverage {
		if c.Status != "EXECUTED" {
			r.Gate = "REVIEW_REQUIRED"
		}
	}
	if r.Quality != nil {
		r.Gate = "REVIEW_REQUIRED"
	}
}

// Stage records include pre-send validation failures; HTTP requests do not.
func qualityStageRequests(q *QualityReport, stage string) int {
	count := 0
	for _, call := range q.Calls {
		if call.Stage == stage && call.Usage.Requests > 0 {
			count += call.Usage.Requests
		}
	}
	return count
}
func Markdown(r Report) string { return markdownWithOrigins238(r, true) }

// Private presentation-only ablation; never an inference or HTTP request flag.
func markdownWithOrigins238(r Report, showOrigins bool) string {
	return markdownWithOriginEscaper238(r, showOrigins, md)
}

func markdownWithOriginEscaper238(r Report, showOrigins bool, escape func(string) string) string {
	md := escape
	var b strings.Builder
	fmt.Fprintf(&b, "# 合约审计报告\n\n项目：%s（%s）\n\n报告 ID：%s\n\n分析：%s；AI：%s；预警：%s。\n\n源码摘要：%s\n\n规则摘要：%s\n\n", md(r.Project), md(r.BusinessVersion), r.ID, r.AnalysisStatus, r.AIStatus, r.Gate, r.SourceDigest, r.RuleDigest)
	if r.AIStatus == "MOCK" {
		b.WriteString("**此报告使用确定性 mock，不是真实模型审计。**\n\n")
	}
	fmt.Fprintf(&b, "模式：%s。\n\n", md(r.Mode))
	if r.Quality != nil {
		fmt.Fprintf(&b, "统一审计：%s；流程：%s；内容：%s；修复：%s。\n\n", md(r.Quality.Version), md(r.Quality.Execution), md(r.Quality.Semantics), md(r.Quality.FixVerification))
		if r.Quality.EffectScopePolicy != "" {
			b.WriteString("证据范围：源码条件分析；SDK 实际执行未观测，真实账本提交未观测。结构化范围绑定不代表解释、建议或补丁已经验证。\n\n")
		}
		if showOrigins {
			b.WriteString("AI 候选复核是模型建议，人工确认和补丁执行验证分别记录。原始候选及拟撤销理由保留在报告 JSON 中。\n\n")
		} else {
			b.WriteString("AI 候选复核是模型建议，人工确认和补丁执行验证分别记录。原始候选及拟撤销理由保留在 JSON 的 quality.candidates 中。\n\n")
		}
		for _, pkg := range r.Quality.Packages {
			if pkg.Quality != nil {
				fmt.Fprintf(&b, "- Go 包目录 %s · %s · Agent %s · %d 条发现\n",
					md(pkg.Directory), md(pkg.Quality.Execution), md(pkg.AIStatus), len(pkg.FindingIDs))
				if len(pkg.CallBindings) > 0 {
					fmt.Fprintf(&b, "  跨包调用与声明 %d 条，按原始源码绑定。运行行为待复核。\n", len(pkg.CallBindings))
				}
				if len(pkg.AdapterBindings) > 0 {
					fmt.Fprintf(&b, "  构造参数与接口适配器 %d 条，实际分派及链上结果待复核。\n", len(pkg.AdapterBindings))
				}
				if pkg.SDKInterface != nil {
					fmt.Fprintf(&b, "  版本固定的 SDK 接口 %s，指纹 %s。\n", md(pkg.SDKInterface.Version), md(pkg.SDKInterface.InterfaceSHA))
				}
			}
		}
		if r.Quality.PromptDigestScope != "" {
			b.WriteString("报告 prompt_digest 标识基础协议；实际完整提示词摘要见 quality.calls[].prompt_sha256，完整请求摘要见 request_sha256。\n\n")
		}
		if repair := r.Quality.ReviewRepair; repair != nil {
			fmt.Fprintf(&b, "追加 AI 修订：%s；首次待定候选：%s；新增阶段记录：%d；HTTP 请求：%d。首次输出与检查保留于 quality.review_repair，仍需内容复核。\n\n", md(repair.Status), md(strings.Join(repair.CandidateIDs, ", ")), repair.CallsAdded, qualityStageRequests(r.Quality, "candidate_review_repair"))
		}
		if repair := r.Quality.BusinessRepair227; repair != nil {
			fmt.Fprintf(&b, "业务建议追加复核：%s；新增阶段记录：%d；HTTP 请求：%d；耗时：%dms。首次输出与检查保留于 quality.business_review_repair227，不代表首次通过，仍需人工内容确认及补丁执行验证。\n\n", md(repair.Status), repair.CallsAdded, qualityStageRequests(r.Quality, "business_review_repair"), repair.DurationMS)
		}
		if len(r.Quality.EvidenceBindings) > 0 {
			fmt.Fprintf(&b, "程序重新绑定源码行证据：%d 条；原始模型位置与源码摘要保留于 quality.host_discovery_evidence_bindings。此操作只校准位置，解释和建议仍需复核。\n\n", len(r.Quality.EvidenceBindings))
		}
		for _, row := range r.Quality.ScopedSecurityReviews {
			fmt.Fprintf(&b, "- %s 局部模型复核，候选待确认。状态 %s。", md(row.CandidateID), md(row.Status))
			if a := row.Assessment; a != nil {
				fmt.Fprintf(&b, " 解释 %s，成立前提 %s，修复建议 %s。", md(a.Explanation.Status), md(a.Preconditions.Status), md(a.Suggestion.Status))
			}
			b.WriteByte('\n')
		}
		for _, c := range r.Quality.Candidates {
			if c.SourceFields242 != nil {
				if c.SourceFields242.Actor == "HOST_VERIFIED_FIELD_REPAIR" {
					b.WriteString("本候选部分错误事实字段由程序依据源码修订；原模型内容和程序修订记录保留在 JSON，业务判断与补丁效果仍待复核。\n\n")
				} else {
					b.WriteString("本候选部分字段由程序按模型选择的源码事实生成；原模型内容保留在 JSON，业务影响与补丁效果仍待复核。\n\n")
				}
			}
			if binding := c.PreconditionBinding; binding != nil {
				fmt.Fprintf(&b, "程序生成成立前提：%s；策略：%s；源码：%s；条件记录：%s。原模型前提：%s。解释、建议和内容确认仍单独复核。\n\n", md(binding.Actor), md(binding.Policy), md(binding.SourceDigest), md(strings.Join(binding.CaseIDs, ", ")), md(binding.ModelText))
			}
			if reference := c.ReferenceBinding; reference != nil {
				fmt.Fprintf(&b, "程序按本次输入绑定复核编号：%s → %s；原编号和来源保留，内容仍需复核。\n\n", md(reference.ModelID), md(reference.CandidateID))
			}
			fmt.Fprintf(&b, "- %s / %s：%s；依据：%s；待处理：%s\n", md(c.ID), md(c.Original.Category), md(c.Disposition), md(c.Basis), md(strings.Join(c.Checks, ", ")))
			for _, constraint := range c.DecisionConstraints {
				fmt.Fprintf(&b, "  源码决策约束 %s：%s；范围：%s\n", md(constraint.ID), md(constraint.Obligation), md(constraint.Scope))
			}
		}
		b.WriteString("\n")
		b.WriteString("## 业务约束与审计范围\n\n")
		if r.Quality.SourceFacts != nil {
			for _, t := range r.Quality.SourceFacts.Transfers {
				fmt.Fprintf(&b, "- 转账源码事实 %s / %s：%s；写入顺序 %s；%s\n", md(t.ID), md(t.Function), md(t.Version), md(strings.Join(t.WriteOrder, "→")), md(t.Scope))
			}
		}
		for _, c := range r.Quality.TransferTopics {
			fmt.Fprintf(&b, "- 转账专项 %s / %s：%s；仅为条件源码效果，业务要求及完整修复仍待确认。\n", md(c.ID), md(c.Topic), md(c.Status))
			fmt.Fprintf(&b, "  条件见证：%s；门禁：%s\n", md(string(JSON(c.Witness))), md(strings.Join(c.Checks, ", ")))
			if c.Proposal != nil {
				fmt.Fprintf(&b, "  AI依据：%s；成立前提：%s；建议：%s\n", md(c.Proposal.Basis), md(c.Proposal.Preconditions), md(c.Proposal.Suggestion))
			}
		}
		for _, c := range r.Quality.SourceReturns {
			fmt.Fprintf(&b, "- 源码自述返回约束 %s：%s；源码关系：%s；外部策略未确认。%s\n", md(c.ID), md(c.Status), md(c.SourceStatus), md(c.Scope))
			if c.Contract != nil {
				fmt.Fprintf(&b, "  源码声明：%s；路由：%s / 参数 %s；返回目标：%s。\n", md(c.Contract.Declaration.Quote), md(c.Contract.Method), md(c.Contract.Argument), md(c.Contract.Mode))
			}
			if c.Witness != nil {
				fmt.Fprintf(&b, "  条件源码见证：%s\n", md(string(JSON(c.Witness))))
			}
			if c.Proposal != nil {
				fmt.Fprintf(&b, "  AI依据：%s；成立前提：%s；建议：%s\n", md(c.Proposal.Basis), md(c.Proposal.Preconditions), md(c.Proposal.Suggestion))
			}
			if len(c.Checks) > 0 {
				fmt.Fprintf(&b, "  待处理：%s\n", md(strings.Join(c.Checks, ", ")))
			}
		}
		for _, c := range r.Quality.BusinessChecks {
			if showOrigins {
				writeOriginMarkdownWithEscaper238(&b, r, c, md)
			}
			fmt.Fprintf(&b, "- %s / %s：%s；源码形状：%s；限定：%s\n", md(c.Kind), md(c.Function), md(c.Status), md(c.SourceStatus), md(c.Scope))
			for _, cause := range c.Causes {
				fmt.Fprintf(&b, "  程序源码事实 %s：%s；对应修复方向：%s；未证明完整建议或补丁。\n", md(cause.Code), md(cause.Fact), md(cause.Repair))
			}
			if c.ReplayPreconditions != nil && c.Proposal != nil {
				fmt.Fprintf(&b, "  AI依据：%s\n  程序核对的成立前提：%s\n  待复核建议：%s\n", md(c.Proposal.Basis), md(c.ReplayPreconditions.Rendered), md(c.Proposal.Suggestion))
			} else if c.Proposal != nil {
				fmt.Fprintf(&b, "  AI依据：%s；成立前提：%s；建议：%s\n", md(c.Proposal.Basis), md(c.Proposal.Preconditions), md(c.Proposal.Suggestion))
			}
			for _, claim := range c.QualityClaims227 {
				if c.ReplayPreconditions != nil && claim.Code == replayVisibilityCode {
					continue
				}
				fmt.Fprintf(&b, "  内容门禁 %s / %s：%s；仅为来源绑定检查，未批准完整建议。\n", md(claim.Code), md(claim.Field), md(claim.Quote))
			}
		}
		for _, scope := range r.Quality.AuditScope {
			fmt.Fprintf(&b, "- 范围 %s：%s；%s\n", md(scope.Dimension), md(scope.Status), md(scope.Note))
		}
		b.WriteString("\n")
	}
	if r.Mode == "assist" {
		b.WriteString("AI 仅解释已有规则发现，不增加风险项；解释不代表独立确认。\n\n")
	}
	if r.Mode == "llm" || r.Mode == "hybrid" {
		b.WriteString("实验性模型风险发现模式：AI 候选可能误报或漏报，需人工复核。\n\n")
	}
	b.WriteString("规则/模型发现均为候选；完整性存证不证明审计结论正确。未发现项只适用于本次有限模式。\n\n")
	for i, f := range r.Findings {
		fmt.Fprintf(&b, "## %d. %s [%s / %s]\n\n位置：%s:%d–%d；来源：%s；证据：%s；人工状态：%s。\n\n原始事实：%s\n\n原因：%s\n\n成立前提：%s\n\n建议：%s\n\n验证：%s\n\n", i+1, md(f.Title), f.Category, f.Severity, md(f.Evidence.File), f.Evidence.StartLine, f.Evidence.EndLine, f.Origin, f.Kind, f.Review, md(f.Fact), md(f.Reason), md(f.Preconditions), md(f.Suggestion), f.Verification)
		for _, line := range strings.Split(f.Evidence.Quote, "\n") {
			b.WriteString("    " + line + "\n")
		}
		b.WriteString("\n")
		if f.ModelExplanation != nil {
			m := f.ModelExplanation
			b.WriteString("AI 校验范围：引用已校验；解释待复核；修复未验证。候选的人工确认不代表确认 AI 建议。\n\n")
			fmt.Fprintf(&b, "AI 补充意见（建议需复核）：%s\n\nAI 前提：%s\n\nAI 建议：%s\n\n", md(m.Reason), md(m.Preconditions), md(m.Suggestion))
		}
	}
	b.WriteString("## 覆盖与诊断\n\n")
	for _, c := range r.Coverage {
		fmt.Fprintf(&b, "- %s：%s；%s\n", c.Category, c.Status, md(c.Note))
	}
	for _, d := range r.Diagnostics {
		fmt.Fprintf(&b, "- %s/%s：%s\n", d.Stage, d.Code, md(d.Message))
	}
	return b.String()
}

// Replacer is immutable after construction; its lazy build is guarded by sync.Once.
// Preserve exact prior replacements, and share it across concurrent report exports.
var markdownEscaper238 = strings.NewReplacer("<", "&lt;", ">", "&gt;", "\r", "", "\n", " ", "[", "\\[", "]", "\\]")

func md(s string) string { return markdownEscaper238.Replace(s) }
