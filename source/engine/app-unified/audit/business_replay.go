package audit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"strings"
)

// This policy requires duplicate identifiers to be rejected before state API
// writes (after reading the marker), with a checked nonempty durable marker. It is explicitly supplied
// by the auditor; it is not inferred from comments or a function's name.
type ReplayRequirement struct {
	Normalization string `json:"identifier_normalization,omitempty"`
	Identifier    string `json:"identifier_parameter"`
	Namespace     string `json:"marker_namespace"`
}
type BusinessCheck struct {
	ReplayPreconditions  *ReplayPreconditionsBinding   `json:"host_replay_preconditions,omitempty"`
	ConditionsR03        *ReceiverConditionContractR03 `json:"receiver_condition_contract_r03,omitempty"`
	ReceiverR02          *ReceiverReplayProofR01       `json:"source_receiver_replay_r02,omitempty"`
	ReplayConditions     *ReplayAttemptConditions      `json:"replay_attempt_conditions,omitempty"`
	Delegation           *ReplayDelegationProof        `json:"source_delegation_binding,omitempty"`
	HelperR04            *ReplayHelperWitnessR04       `json:"source_helper_return_r04,omitempty"`
	Origin237            *ReplayOrigin237              `json:"requirement_origin237,omitempty"`
	QualityClaims227     []BusinessQualityWitness227   `json:"business_quality_claims227,omitempty"`
	MarkerInputPath226   *MarkerInputPath226           `json:"marker_input_path226,omitempty"`
	ToolVersion          string                        `json:"tool_version"`
	ID                   string                        `json:"check_id"`
	Kind                 string                        `json:"kind"`
	Function             string                        `json:"function"`
	Requirement          ReplayRequirement             `json:"requirement"`
	SourceStatus         string                        `json:"source_status"`
	Status               string                        `json:"status"`
	Scope                string                        `json:"scope"`
	Evidence             *Evidence                     `json:"evidence,omitempty"`
	Observations         []Evidence                    `json:"observations"`
	Checks               []string                      `json:"checks"`
	Proposal             *BusinessDecision             `json:"model_proposal,omitempty"`
	Causes               []ReplayCause                 `json:"source_causes,omitempty"`
	ResolvedReads        []ReplayReadWitness           `json:"resolved_read_helpers,omitempty"`
	MarkerInputDomain222 *MarkerInputDomain222         `json:"marker_input_domain222,omitempty"`
	MarkerAdvice222      []MarkerAdvice222             `json:"marker_advice222,omitempty"`
}

const ReplayToolVersion = "business-replay/1.3"

type BusinessDecision struct {
	ReceiverExplanationR03 *ReceiverExplanationR03 `json:"receiver_explanation_r03,omitempty"`
	ReceiverPlanR02        *ReceiverRepairPlanR02  `json:"receiver_repair_plan,omitempty"`
	ID                     string                  `json:"check_id"`
	Disposition            string                  `json:"disposition"`
	Basis                  string                  `json:"basis"`
	Preconditions          string                  `json:"preconditions"`
	Suggestion             string                  `json:"suggestion"`
	EvidenceIDs            []string                `json:"evidence_ids"`
	CauseIDs               []string                `json:"cause_ids,omitempty"`
	RepairActions          []string                `json:"repair_actions,omitempty"`
}
type ScopeAssessment struct {
	Dimension string `json:"dimension"`
	Status    string `json:"status"`
	Note      string `json:"note"`
}

func validateReplayRequirements(p Policy) error {
	if len(p.Replays) > 16 {
		return fmt.Errorf("replay policy limit")
	}
	for function, r := range p.Replays {
		if r.Normalization != "" && r.Normalization != "trim_space" {
			return fmt.Errorf("unsupported replay identifier normalization")
		}
		if !token.IsIdentifier(function) || function == "_" || !token.IsIdentifier(r.Identifier) || r.Identifier == "_" || r.Namespace == "" || len(r.Namespace) > 128 || strings.TrimSpace(r.Namespace) != r.Namespace {
			return fmt.Errorf("explicit replay function, identifier parameter and marker namespace required")
		}
	}
	return nil
}
func auditScope(s Snapshot, checks []BusinessCheck) []ScopeAssessment {
	r := []ScopeAssessment{{"source_risk_categories", "HEURISTIC_REVIEW", "使用当前规则清单界定源码风险复核范围"}, {"arithmetic_and_statement_claims", "BOUNDED_SOURCE_SUBSET", "仅核算受支持语法的整数和语句顺序，不能证明任意自然语言或所有执行路径"}}
	status, note := "NOT_DECLARED", "未声明防重放业务规则，不能推定所有方法允许重复或都需要防重放"
	if len(checks) > 0 {
		status, note = "BOUNDED_SOURCE_CHECK", "显式防重放规则已检查；仅可展开单层透明 GetState 包装，其他辅助调用和复杂控制流保持未知，未验证链上提交或回滚"
	}
	if replayHelperObligationR04(checks) != "" {
		note = "显式防重放规则已检查；支持单层透明GetState及已绑定的纯字符串/错误判重辅助函数；复杂或未绑定流程仍未知，未验证链上提交或回滚"
	}
	for _, check := range checks {
		if check.ToolVersion == nestedReplayVersion {
			note = "显式防重放规则及受支持的入口委托、多层状态读写包装已绑定；逐操作记录命名空间、参数来源、顺序和错误传播/丢弃，保留已有空标识守卫。键一致不代表业务写入错误已处理，也不证明真实SDK、提交、回滚或并发重放安全；未覆盖形状保持未知"
			break
		}
		if check.Delegation != nil {
			note += "；其中纯调用委托记录单独绑定规范入口、最多四层返回调用、字符串参数与不可变别名、标记读写键及错误分支；未覆盖形状保持未知，不证明真实SDK、提交或并发重放安全"
			break
		}
	}
	if receiverReplayObligationR02(checks) != "" {
		note += "；接收者路径还绑定GetArgs、不可变别名、纯字符串包装、显式归一化策略和原输入守卫；建议计划仅作源码对齐预检，不证明补丁已执行"
	}
	r = append(r, ScopeAssessment{"business_replay", status, note})
	transferStatus, transferNote := "NOT_ESTABLISHED", "未建立受支持的转账形状，不表示不存在转账或资金风险"
	if len(factsFor(s).Transfers) > 0 {
		transferStatus, transferNote = "BOUNDED_CONDITIONAL_TRANSITIONS", "仅核算支持形状的原生整数守卫、回绕与不同/相同账户写入顺序；假设读写成功，不证明链上原子性或资金安全"
	}
	r = append(r, ScopeAssessment{"transfer_arithmetic", transferStatus, transferNote})
	for _, d := range []string{"financial_conservation", "state_machine_transitions", "cross_contract_atomicity", "upgrade_and_migration", "privacy_and_cryptography", "availability_and_resource_exhaustion"} {
		r = append(r, ScopeAssessment{d, "NOT_AUTOMATICALLY_VERIFIED", "需要额外业务规则、专项工具和独立执行/人工验证；基础风险未发现不能代替此项验收"})
	}
	return r
}
func literalString(e ast.Expr) (string, bool) {
	v, ok := e.(*ast.BasicLit)
	if !ok || v.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(v.Value)
	return s, err == nil
}
func returnsSDKError(body *ast.BlockStmt, imports map[string]string) bool {
	if body == nil || len(body.List) != 1 {
		return false
	}
	r, ok := body.List[0].(*ast.ReturnStmt)
	if !ok || len(r.Results) != 1 {
		return false
	}
	c, ok := r.Results[0].(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Error" {
		return false
	}
	p, ok := sel.X.(*ast.Ident)
	return ok && p.Obj == nil && imports[p.Name] == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
}
func replayReceiverType(f *ast.FuncDecl) string {
	if f.Recv == nil || len(f.Recv.List) != 1 {
		return ""
	}
	e := f.Recv.List[0].Type
	if x, ok := e.(*ast.StarExpr); ok {
		e = x.X
	}
	id, ok := e.(*ast.Ident)
	if !ok {
		return "?"
	}
	return id.Name
}
func replayEntryFound(units []*factUnit, target *ast.FuncDecl) bool {
	found := false
	for _, u := range units {
		for _, d := range u.tree.Decls {
			router, ok := d.(*ast.FuncDecl)
			if !ok || router.Name.Name != "InvokeContract" || router.Body == nil {
				continue
			}
			ast.Inspect(router.Body, func(n ast.Node) bool {
				if _, ok := n.(*ast.FuncLit); ok {
					return false
				}
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if target.Recv == nil {
					if id, ok := c.Fun.(*ast.Ident); ok && id.Name == target.Name.Name && (id.Obj == nil || id.Obj.Kind == ast.Fun) {
						found = true
					}
				}
				if target.Recv != nil && replayReceiverType(router) == replayReceiverType(target) && router.Recv != nil && len(router.Recv.List[0].Names) == 1 {
					if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == target.Name.Name {
						if id, ok := sel.X.(*ast.Ident); ok && id.Obj == router.Recv.List[0].Names[0].Obj {
							found = true
						}
					}
				}
				return true
			})
		}
	}
	return found
}
func checkReplayRequirements(s Snapshot) []BusinessCheck {
	result := []BusinessCheck{}
	if len(s.Policy.Replays) == 0 {
		return result
	}
	sdkStatus := sdkReference(s).Status
	units := []*factUnit{}
	functions := map[string][]factFunction{}
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, file.Path, file.Data, 0)
		if err != nil {
			continue
		}
		u := &factUnit{file, tree, fs, factImports(tree)}
		units = append(units, u)
		for _, d := range tree.Decls {
			if f, ok := d.(*ast.FuncDecl); ok && f.Body != nil {
				functions[f.Name.Name] = append(functions[f.Name.Name], factFunction{u, f})
			}
		}
	}
	names := []string{}
	for name := range s.Policy.Replays {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		r := s.Policy.Replays[name]
		check := BusinessCheck{ToolVersion: ReplayToolVersion, ID: "b_" + Hash([]byte(ReplayToolVersion + "/" + s.Digest + "/replay/" + name))[:32], Kind: "BIZ-R01", Function: name, Requirement: r, SourceStatus: "UNSUPPORTED_FLOW", Status: "SOURCE_ONLY", Scope: "Checks duplicate rejection after marker reads and before protected state writes; direct SDK or one transparent GetState wrapper. No source execution, chain commit/rollback, caller trust or complete business safety proof.", Observations: []Evidence{}, Checks: []string{}}
		fs := functions[name]
		if len(fs) != 1 {
			check.Checks = append(check.Checks, "FUNCTION_MISSING_OR_AMBIGUOUS")
			result = append(result, check)
			continue
		}
		f, u := fs[0].decl, fs[0].unit
		e := u.evidence(f)
		check.Evidence = &e
		if f.Recv != nil && s.replayHelpersR04 {
			if bound, ok := receiverBusinessCheckR02(s, check); ok {
				result = append(result, *bound)
				continue
			}
		}
		if r.Normalization != "" {
			check.Checks = append(check.Checks, "REPLAY_NORMALIZATION_NOT_SUPPORTED_BY_ACTIVE_VERIFIER")
			result = append(result, check)
			continue
		}
		if !replayEntryFound(units, f) {
			if delegated := checkDelegatedReplay(s, fs[0], r); delegated != nil {
				result = append(result, *delegated)
				continue
			}
		}
		if !replayEntryFound(units, f) || len(f.Body.List) > 128 || sdkStatus != "DECLARED_VERSION_MATCH" {
			check.Checks = append(check.Checks, "ENTRY_OR_SDK_NOT_BOUND")
			result = append(result, check)
			continue
		}
		if s.replayHelpersR04 && f.Recv == nil && f.Type.Params != nil && len(f.Type.Params.List) == 0 {
			if bound, ok := replayHelperCheckR04(s, check); ok {
				result = append(result, *bound)
				continue
			}
		}
		var parameter *ast.Ident
		for _, field := range f.Type.Params.List {
			for _, id := range field.Names {
				if id.Name == r.Identifier {
					parameter = id
				}
			}
		}
		if parameter == nil {
			check.Checks = append(check.Checks, "IDENTIFIER_PARAMETER_NOT_FOUND")
			result = append(result, check)
			continue
		}
		unsupported := false
		readAt, guardAt, markAt, firstWrite := -1, -1, -1, -1
		businessWrites, markerWrites := 0, 0
		var stored *ast.Ident
		var emptyMarkerEvidence *Evidence
		var inputMarkerEvidence *Evidence
		var markerInputPath *MarkerInputPath226
		boundReads := map[*ast.CallExpr]boundReplayRead{}
		receiverInits235 := map[*ast.AssignStmt]bool{}
		methodReads235 := false
		ast.Inspect(f.Body, func(n ast.Node) bool {
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}
			if c, ok := n.(*ast.CallExpr); ok {
				if read, ok := transparentReplayRead(u, c, parameter, functions); ok {
					boundReads[c] = read
					check.ResolvedReads = append(check.ResolvedReads, read.witness)
				} else if read, ok := transparentMethodReplayRead235(s, fs[0], c, parameter, functions, units); ok {
					boundReads[c] = read
					receiverInits235[read.receiverInit235] = true
					methodReads235 = true
					check.ResolvedReads = append(check.ResolvedReads, read.witness)
				}
			}
			return true
		})
		replayCallName := func(c *ast.CallExpr) string {
			if _, ok := boundReads[c]; ok {
				return "GetState"
			}
			return sdkCallName(c, u.imports)
		}
		knownErrors := map[*ast.Object]bool{}
		checkedWrites := map[*ast.CallExpr]bool{}
		markerCall := func(c *ast.CallExpr) bool {
			if read, ok := boundReads[c]; ok {
				id, yes := read.key.(*ast.Ident)
				return yes && read.namespace == r.Namespace && id.Obj == parameter.Obj && id.Name == parameter.Name
			}
			if len(c.Args) < 2 {
				return false
			}
			ns, ok := literalString(c.Args[0])
			id, iok := c.Args[1].(*ast.Ident)
			return ok && ns == r.Namespace && iok && id.Obj == parameter.Obj && id.Name == parameter.Name
		}
		for i, stmt := range f.Body.List {
			var assign *ast.AssignStmt
			var next ast.Stmt
			if g, ok := stmt.(*ast.IfStmt); ok {
				assign, _ = g.Init.(*ast.AssignStmt)
				next = stmt
				if g.Else != nil || !returnsSDKError(g.Body, u.imports) {
					unsupported = true
				}
			} else {
				assign, _ = stmt.(*ast.AssignStmt)
				if i+1 < len(f.Body.List) {
					next = f.Body.List[i+1]
				}
			}
			// A read result or marker can be invalidated after it was observed.
			// Keep a closed straight-line subset rather than carrying a stale
			// guard witness through assignments that this tool cannot prove.
			if assign != nil {
				allowed := receiverInits235[assign]
				if len(assign.Rhs) == 1 {
					if call, ok := assign.Rhs[0].(*ast.CallExpr); ok {
						method := replayCallName(call)
						allowed = method == "GetState" || method == "PutState"
					}
				}
				if !allowed {
					unsupported = true
				}
				if stored != nil {
					for _, lhs := range assign.Lhs {
						if id, ok := lhs.(*ast.Ident); ok && id.Obj == stored.Obj {
							unsupported = true
						}
					}
				}
			}
			if a, ok := stmt.(*ast.AssignStmt); ok {
				for _, rhs := range a.Rhs {
					if id, ok := rhs.(*ast.Ident); ok && id.Obj == parameter.Obj {
						unsupported = true
					}
				}
				for _, lhs := range a.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && id.Obj == parameter.Obj {
						unsupported = true
					}
				}
			}
			if assign != nil && len(assign.Rhs) == 1 {
				if c, ok := assign.Rhs[0].(*ast.CallExpr); ok {
					method := replayCallName(c)
					if len(assign.Lhs) == 2 {
						if id, ok := assign.Lhs[1].(*ast.Ident); ok {
							knownErrors[id.Obj] = true
						}
					}
					if method == "PutState" && len(assign.Lhs) == 1 && next != nil {
						if id, ok := assign.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
							knownErrors[id.Obj] = true
							if errorReject(next, id, u.imports) {
								checkedWrites[c] = true
							}
						}
					}
					if method == "GetState" && markerCall(c) && len(assign.Lhs) == 2 {
						if id, ok := assign.Lhs[0].(*ast.Ident); ok {
							if er, ok := assign.Lhs[1].(*ast.Ident); ok && next != nil && errorReject(next, er, u.imports) {
								if _, top := stmt.(*ast.AssignStmt); top {
									stored = id
									readAt = i
									check.Observations = append(check.Observations, u.evidence(c))
								} else {
									unsupported = true
								}
							} else {
								unsupported = true
							}
						}
					}
				}
			}
			if g, ok := stmt.(*ast.IfStmt); ok && g.Init == nil && stored != nil {
				if b, ok := g.Cond.(*ast.BinaryExpr); ok && b.Op == token.NEQ {
					if id, ok := b.X.(*ast.Ident); ok && id.Obj == stored.Obj {
						if empty, ok := literalString(b.Y); ok && empty == "" {
							guardAt = i
							check.Observations = append(check.Observations, u.evidence(g))
						}
					}
				}
			}
			if ret, ok := stmt.(*ast.ReturnStmt); ok {
				if i != len(f.Body.List)-1 || len(ret.Results) != 1 {
					unsupported = true
				}
			}
			switch stmt.(type) {
			case *ast.AssignStmt, *ast.IfStmt, *ast.ReturnStmt, *ast.ExprStmt:
			default:
				unsupported = true
			}
			ast.Inspect(stmt, func(n ast.Node) bool {
				if _, ok := n.(*ast.FuncLit); ok {
					unsupported = true
					return false
				}
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				method := replayCallName(c)
				if method != "" {
					if (method == "GetState" || method == "PutState") && len(c.Args) >= 2 {
						if _, ok := literalString(c.Args[0]); !ok {
							unsupported = true
						}
					}
					if method != "GetState" && method != "PutState" && method != "GetArgs" {
						unsupported = true
						return true
					}
					if method == "GetState" && len(c.Args) == 2 {
						if ns, ok := literalString(c.Args[0]); ok && ns == r.Namespace {
							if _, literal := c.Args[1].(*ast.BasicLit); !literal && !markerCall(c) {
								unsupported = true
							}
						}
					}
					if method == "PutState" {
						if !checkedWrites[c] {
							unsupported = true
						}
						if firstWrite < 0 {
							firstWrite = i
						}
						if markerCall(c) && len(c.Args) == 3 {
							markerWrites++
							if markerWrites > 1 {
								unsupported = true
							}
							if value, ok := literalString(c.Args[2]); ok && value != "" {
								markAt = i
								check.Observations = append(check.Observations, u.evidence(c))
							} else if ok {
								e := u.evidence(c)
								emptyMarkerEvidence = &e
								check.Observations = append(check.Observations, e)
							} else if !ok {
								if path := sourceMarkerInputPath226(s, r, fs[0], c); path != nil {
									markerInputPath = path
									e := u.evidence(c)
									check.Observations = append(check.Observations, e)
									if path.Status == markerNonemptyStatus226 {
										markAt = i
									} else {
										inputMarkerEvidence = &e
									}
								} else {
									unsupported = true
								}
							}
						} else {
							businessWrites++
						}
					}
					return true
				}
				if _, ok := c.Fun.(*ast.ArrayType); ok {
					return true
				}
				if id, ok := c.Fun.(*ast.Ident); ok && id.Obj == nil && (id.Name == "string" || id.Name == "len" || id.Name == "int" || id.Name == "int8" || id.Name == "int16" || id.Name == "int32" || id.Name == "int64") {
					return true
				}
				if sel, ok := c.Fun.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok {
						path := u.imports[id.Name]
						if id.Obj == nil && ((path == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" && (sel.Sel.Name == "Error" || sel.Sel.Name == "Success")) || path == "strconv") {
							return true
						}
						if sel.Sel.Name == "Error" && knownErrors[id.Obj] && len(c.Args) == 0 {
							return true
						}
					}
				}
				unsupported = true
				return true
			})
		}
		// The checked marker is already a business effect; another write is not required.
		markerOnly := s.replayCoverage226 && businessWrites == 0 && markerWrites > 0
		if s.replayCoverage226 && !unsupported && (markerOnly || markerInputPath != nil) {
			check.ToolVersion = ReplayCoverageVersion226
			check.ID = "b_" + Hash([]byte(check.ToolVersion + "/" + s.Digest + "/replay/" + name))[:32]
			check.MarkerInputPath226 = markerInputPath
			check.Scope += " " + replayCoverageScope226
		}
		if methodReads235 {
			check.ToolVersion = ReplayMethodsVersion235
			check.ID = "b_" + Hash([]byte(check.ToolVersion + "/" + s.Digest + "/replay/" + name))[:32]
			check.Scope += " " + replayMethodScope235
		}
		if unsupported || businessWrites == 0 && !markerOnly {
			check.Checks = append(check.Checks, "COMPLEX_FLOW_OR_UNPROVED_EFFECTS")
		} else if readAt >= 0 && guardAt > readAt && guardAt < firstWrite && markAt > guardAt {
			check.SourceStatus = "GUARD_AND_MARKER_PRESENT"
		} else {
			check.SourceStatus = "DECLARED_GUARD_MISSING"
			check.Checks = append(check.Checks, "REPLAY_REQUIREMENT_NOT_ESTABLISHED_BEFORE_STATE_CALLS")
			if readAt < 0 {
				check.Causes = append(check.Causes, replayCause(s, check, "MARKER_READ_MISSING", "缺少对同一标识的标记读取；仅覆盖写入不能拒绝重复。", "READ_AND_REJECT_DUPLICATE", check.Evidence))
			} else if guardAt <= readAt || (firstWrite >= 0 && guardAt >= firstWrite) {
				check.Causes = append(check.Causes, replayCause(s, check, "DUPLICATE_GUARD_MISSING_OR_LATE", "读取后未在首次状态写入前显式拒绝已使用标识。", "REJECT_DUPLICATE_BEFORE_WRITES", check.Evidence))
			}
			if markAt < 0 {
				code, fact, evidence := "NONEMPTY_MARKER_MISSING", "未建立与非空判重一致的持久标记写入。", check.Evidence
				if emptyMarkerEvidence != nil {
					code, fact, evidence = "EMPTY_MARKER_WRITE", "标记写入的是空字符串，读回后不满足 used != 空字符串的重复拒绝条件；这不是 GetState 当前状态与已提交状态的区别。", emptyMarkerEvidence
				} else if inputMarkerEvidence != nil {
					code, fact, evidence = emptyMarkerInputCause226, "源码条件求值找到字符串输入为空、相关状态读取为空且SDK错误为nil时，写入空标记并到达成功返回的有界路径；未建立声明的非空标记。不证明外部路由可达、所有输入重复成功或链上提交。", inputMarkerEvidence
				}
				check.Causes = append(check.Causes, replayCause(s, check, code, fact, "WRITE_NONEMPTY_MARKER", evidence))
			}
		}
		if s.sdkPaths222 {
			check.MarkerInputDomain222 = markerInputDomain222(s, check, fs[0])
		}
		check.Origin237 = replayOrigin237(s, check)
		result = append(result, check)
	}
	return result
}

func applyBusinessReview(s Snapshot, records []BusinessCheck, decisions []BusinessDecision, ref SDKReference) ([]BusinessCheck, error) {
	if len(records) == 0 {
		if len(decisions) > 0 {
			return records, fmt.Errorf("BUSINESS_REVIEW_FOREIGN_ID")
		}
		return records, nil
	}
	out := append([]BusinessCheck{}, records...)
	byID := map[string]BusinessDecision{}
	for _, d := range decisions {
		if _, ok := byID[d.ID]; ok {
			return out, fmt.Errorf("BUSINESS_REVIEW_DUPLICATE_ID")
		}
		byID[d.ID] = d
	}
	bad := false
	for i, c := range records {
		d, ok := byID[c.ID]
		if !ok {
			out[i].Status = "UNRESOLVED"
			out[i].Checks = append(out[i].Checks, "BUSINESS_REVIEW_MISSING")
			bad = true
			continue
		}
		delete(byID, c.ID)
		out[i].Proposal = &d
		if !receiverBusinessCanonicalR02(s, c) {
			out[i].Status = "UNRESOLVED"
			out[i].Checks = append(out[i].Checks, "BUSINESS_RECEIVER_SOURCE_NOT_BOUND_R02")
			bad = true
			continue
		}
		if !delegatedReplayCanonical(s, c) {
			out[i].Status = "UNRESOLVED"
			out[i].Checks = append(out[i].Checks, "BUSINESS_DELEGATION_SOURCE_NOT_BOUND")
			bad = true
			continue
		}
		if !replayHelperCheckCanonicalR04(s, c) {
			out[i].Status = "UNRESOLVED"
			out[i].Checks = append(out[i].Checks, "BUSINESS_HELPER_SOURCE_NOT_BOUND_R04")
			bad = true
			continue
		}
		causeChecks := replayDecisionChecks(c, d)
		causeChecks = append(causeChecks, receiverRepairPlanChecksR02(s, c, d)...)
		qualityClaims, qualityChecks := businessQualityChecks227(s, c, d)
		out[i].QualityClaims227 = qualityClaims
		binding := replayEffectivePreconditions(s, c, d, qualityChecks)
		if binding == nil {
			causeChecks = append(causeChecks, qualityChecks...)
		}
		if s.sdkPaths222 {
			witnesses, checks := checkMarkerAdvice222(s, c, d)
			out[i].MarkerAdvice222 = witnesses
			causeChecks = append(causeChecks, checks...)
		}
		out[i].Checks = append(out[i].Checks, causeChecks...)
		valid := d.Disposition == "source_consistent" || d.Disposition == "candidate_violation" || d.Disposition == "unresolved"
		precise := []string{}
		if !valid {
			precise = append(precise, "BUSINESS_REVIEW_DISPOSITION_INVALID")
		}
		if len(causeChecks) > 0 {
			valid = false
		}
		for _, field := range []struct{ name, value string }{{"basis", d.Basis}, {"preconditions", d.Preconditions}, {"suggestion", d.Suggestion}} {
			text := field.value
			if strings.TrimSpace(text) == "" || len(text) > 7200 {
				valid = false
				precise = append(precise, "BUSINESS_REVIEW_TEXT_INVALID:"+field.name)
			}
			if len(sdkTextChecks(s, text, ref)) > 0 {
				valid = false
				precise = append(precise, "BUSINESS_REVIEW_SDK_TEXT_INVALID:"+field.name)
			}
			for _, claim := range []string{"测试均已通过", "已在链上验证", "补丁已验证"} {
				if businessExecutionAssertion(text, claim) {
					valid = false
					precise = append(precise, "BUSINESS_REVIEW_UNVERIFIED_EXECUTION_CLAIM:"+field.name)
				}
			}
		}
		if len(d.EvidenceIDs) != 1 || d.EvidenceIDs[0] != c.ID {
			valid = false
			precise = append(precise, "BUSINESS_REVIEW_EVIDENCE_IDS_MISMATCH")
		}
		if (strings.Contains(d.Suggestion, "GetState") || strings.Contains(d.Suggestion, "PutState")) && !strings.Contains(d.Suggestion, "错误") && !strings.Contains(d.Suggestion, "失败") && !strings.Contains(d.Suggestion, "err") {
			valid = false
			precise = append(precise, "BUSINESS_REVIEW_ERROR_HANDLING_UNSPECIFIED")
		}
		if !valid || c.SourceStatus == "UNSUPPORTED_FLOW" || d.Disposition == "unresolved" || (c.SourceStatus == "GUARD_AND_MARKER_PRESENT" && d.Disposition != "source_consistent") || (c.SourceStatus == "DECLARED_GUARD_MISSING" && d.Disposition != "candidate_violation") {
			out[i].Status = "UNRESOLVED"
			if binding != nil {
				out[i].Checks = append(out[i].Checks, qualityChecks...)
			}
			if s.replayCoverage226 {
				if c.SourceStatus == "UNSUPPORTED_FLOW" {
					precise = append(precise, "BUSINESS_SOURCE_FLOW_UNSUPPORTED")
				}
				if d.Disposition == "unresolved" {
					precise = append(precise, "BUSINESS_MODEL_UNRESOLVED")
				}
				if (c.SourceStatus == "GUARD_AND_MARKER_PRESENT" && d.Disposition != "source_consistent" && d.Disposition != "unresolved") || (c.SourceStatus == "DECLARED_GUARD_MISSING" && d.Disposition != "candidate_violation" && d.Disposition != "unresolved") {
					precise = append(precise, "BUSINESS_REVIEW_DISPOSITION_SOURCE_MISMATCH")
				}
				out[i].Checks = append(out[i].Checks, precise...)
			} else {
				out[i].Checks = append(out[i].Checks, "BUSINESS_REVIEW_NOT_SOURCE_BOUND")
			}
			bad = true
			continue
		}
		if c.SourceStatus == "GUARD_AND_MARKER_PRESENT" {
			out[i].Status = "SOURCE_CONSISTENT_REVIEW_REQUIRED"
		} else {
			out[i].Status = "CANDIDATE_VIOLATION_REVIEW_REQUIRED"
			out[i].ReplayPreconditions = binding
		}
	}
	if len(byID) > 0 || bad {
		return out, fmt.Errorf("BUSINESS_REVIEW_UNKNOWN_OR_UNRESOLVED")
	}
	return out, nil
}
