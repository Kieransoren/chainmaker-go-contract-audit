package audit

import (
	_ "embed"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"sort"
	"strconv"
	"strings"
)

const RuleVersion = "0.5.0-detection-r80"
const legacyDetectionRulesR79 = "0.5.0-detection-r79"

func usesRulesR79(version string) bool {
	return version == RuleVersion || version == legacyDetectionRulesR79
}
const legacyDetectionRulesR77 = "0.5.0-detection-r77"
const legacyDetectionRulesR76 = "0.5.0-detection-r76"
const legacyDetectionRulesR75 = "0.5.0-detection-r75"
const legacyDetectionRulesR74 = "0.5.0-detection-r74"
const legacyDetectionRulesR73 = "0.5.0-detection-r73"
const legacyDetectionRulesR72 = "0.5.0-detection-r72"
const legacyDetectionRulesR71 = "0.5.0-detection-r71"
const legacyDetectionRulesR70 = "0.5.0-detection-r70"
const legacyDetectionRulesR69 = "0.5.0-detection-r69"
const legacyDetectionRulesR68 = "0.5.0-detection-r68"
const legacyDetectionRulesR67 = "0.5.0-detection-r67"
const legacyDetectionRulesR66 = "0.5.0-detection-r66"
func usesObjectRoleReasons(version string) bool { return usesObjectRoleEchoes(version) || version == legacyDetectionRulesR67 || version == legacyDetectionRulesR66 }
const legacyDetectionRulesR65 = "0.5.0-detection-r65"
const legacyDetectionRulesR64 = "0.5.0-detection-r64"
func usesRulesR64(version string) bool { return usesObjectRoleReasons(version) || version == legacyDetectionRulesR65 || version == legacyDetectionRulesR64 }
const legacyDetectionRulesR63 = "0.5.0-detection-r63"
func usesRulesR63(version string) bool { return usesRulesR64(version) || version == legacyDetectionRulesR63 }
const legacyDetectionRulesR62 = "0.5.0-detection-r62"
func usesRulesR62(version string) bool { return usesRulesR63(version) || version == legacyDetectionRulesR62 }
const legacyDetectionRulesR60 = "0.5.0-detection-r60"
func usesRulesR60(version string) bool { return usesRulesR62(version) || version == legacyDetectionRulesR60 }
const legacyDetectionRulesR59 = "0.5.0-detection-r59"
func usesRulesR59(ruleset string) bool {return usesRulesR60(ruleset) || ruleset == legacyDetectionRulesR59}
const legacyDetectionRulesR57 = "0.5.0-detection-r57"
func usesRulesR57(ruleset string) bool { return usesRulesR59(ruleset) || ruleset == legacyDetectionRulesR57 }
const legacyDetectionRulesR45 = "0.5.0-detection-r45"

func usesRulesR45(ruleset string) bool { return usesRulesR57(ruleset) || ruleset == legacyDetectionRulesR45 }
const legacyDetectionRulesR26 = "0.5.0-detection-r26"

func usesRulesR26(ruleset string) bool { return usesRulesR45(ruleset) || ruleset == legacyDetectionRulesR26 }
const legacyDetectionRulesR25 = "0.5.0-detection-r25"
const legacyDetectionRulesR24 = "0.5.0-detection-r24"
const legacyDetectionRulesR23 = "0.5.0-detection-r23"
const legacyDetectionRulesR22 = "0.5.0-detection-r22"
const legacyDetectionRulesR21 = "0.5.0-detection-r21"
const legacyDetectionRulesR19 = "0.5.0-detection-r19"
const legacyDetectionRulesR18 = "0.5.0-detection-r18"
const legacyDetectionRulesR17 = "0.5.0-detection-r17"
const legacyDetectionRulesR16 = "0.5.0-detection-r16"
const legacyDetectionRulesR15 = "0.5.0-detection-r15"
const legacyDetectionRulesR09 = "0.5.0-detection-r09"
//go:embed sdk239.go
var sdk239Rules []byte

const ruleSpec = "CM-G01:import-bound-time-rand-and-stable-local-alias;CM-G02:import-bound-external-io-and-LookupEnv;CM-G03:package-var-binding-and-delete;CM-G04:explicit-and-adjacent-unused-state-error;CM-G05:ordered-object-bound-integer-float-range-and-NaN;CM-G06:declared-guard-and-entry-bound-state-effects-with-sdk-identity-scope;CM-G07:entry-bound-conditional-cross-contract-state-order;scope:go1.18,directory-scoped-package-indexes,no-SSA;v" + RuleVersion

//go:embed integer_review.go
var integerReviewSource []byte

//go:embed rules.go
var ruleSource []byte

//go:embed rules_helpers.go
var ruleHelpers []byte

//go:embed policy_bindings.go
var policyBindingRules []byte

//go:embed detection_paths.go
var securityPathRules []byte

//go:embed detection_authority.go
var securityAuthorityRules []byte

//go:embed delegated_authority_coverage.go
var delegatedAuthorityCoverageRules []byte

//go:embed delegated_authority_identity.go
var delegatedAuthorityIdentityRules []byte

//go:embed delegated_authority_effect.go
var delegatedAuthorityEffectRules []byte

//go:embed delegated_authority_role.go
var delegatedAuthorityRoleRules []byte

//go:embed delegated_authority_initializer.go
var delegatedAuthorityInitializerRules []byte

//go:embed package_audit.go
var packageAuditRules []byte

//go:embed package_constants.go
var packageConstantRules []byte

//go:embed store_role_policy.go
var storeRolePolicyRules []byte

//go:embed object_role_echo.go
var objectRoleEchoRules []byte

//go:embed object_role_publication.go
var objectRolePublicationRules []byte

//go:embed store_role_object.go
var storeRoleObjectRules []byte

//go:embed store_role_flow.go
var storeRoleFlowRules []byte

//go:embed store_role_paths.go
var storeRolePathRules []byte

//go:embed reentry_state.go
var reentryStateRules []byte

func RuleDigest() string {
	return Hash([]byte(ruleSpec + "\n" + string(ruleSource) + "\x00" + (string(ruleHelpers) + "\x00" + string(policyBindingRules)) + "\x00" + string(securityPathRules) +
		"\x00" + string(securityAuthorityRules) + "\x00" + string(packageAuditRules) + "\x00" + string(packageConstantRules) +
		"\x00" + Hash(sdkReferenceSource) + "\x00" + Hash(sdkReferenceSource235) + "\x00" + Hash(sdkReferenceSource232) +
		"\x00" + Hash(storeMapSDK232) + "\x00" + Hash(storeRolePolicyRules) + "\x00" + Hash(storeRoleFlowRules) + "\x00" + Hash(storeRolePathRules) + "\x00" + Hash(storeRoleObjectRules) + "\x00" + Hash(objectRolePublicationRules) + "\x00" + Hash(objectRoleEchoRules) +
		"\x00" + Hash(reentryStateRules) + "\x00" + Hash(reentryRuntime232) + "\x00" + Hash(reentrySDK240) + "\x00" + Hash(sdkInterface240Source) +
		"\x00" + Hash(reentrySDK2310) + "\x00" + Hash(delegatedAuthorityCoverageRules) +
		"\x00" + Hash(delegatedAuthorityIdentityRules) + "\x00" + Hash(delegatedAuthorityEffectRules) +
		"\x00" + Hash(delegatedAuthorityRoleRules) + "\x00" + Hash(delegatedAuthorityInitializerRules) +
		"\x00" + Hash(sdkInterface236Source) + "\x00" + Hash(sdkSymbolsSource236) + "\x00" + Hash(sdkSymbolsSource239) + "\x00" + Hash(sdk239Rules) + "\x00" + Hash(sdkSymbolsSource238) + "\x00" + Hash(sdkSymbolsSource230) + "\x00" + Hash(integerReviewSource)))
}

type parsed struct {
	f       File
	tree    *ast.File
	set     *token.FileSet
	imports map[string]string
	index   *ruleIndex
}
type ScanResult struct {
	Findings      []Finding
	Coverage      []RuleCoverage
	Diagnostics   []Diagnostic
	SecurityPaths []SecurityPath
}

func Scan(s Snapshot) ScanResult {
	return scan(s, RuleVersion)
}

func scan(s Snapshot, ruleset string) ScanResult {
	r := ScanResult{Findings: []Finding{}, Coverage: []RuleCoverage{}, Diagnostics: []Diagnostic{}}
	for _, c := range Categories {
		r.Coverage = append(r.Coverage, RuleCoverage{c, "EXECUTED", "AST patterns only; no general control/data-flow proof"})
	}
	if len(s.Policy.Protected) == 0 {
		r.Coverage[5].Status = "NEEDS_POLICY"
		r.Coverage[5].Note = "provide protected_methods in audit-policy.json; public writes are not automatically vulnerabilities"
	}
	r.Coverage[6].Status = "BOUNDED_SOURCE_CHECK"
	r.Coverage[6].Note = "识别限定的入口调用顺序与状态位置关系，VM 内再次进入和状态可见性需复核"
	packages := map[string][]parsed{}
	directories := []string{}
	mixed := map[string]bool{}
	for _, f := range s.Manifest.Files {
		if !strings.HasSuffix(f.Path, ".go") {
			continue
		}
		set := token.NewFileSet()
		t, err := parser.ParseFile(set, f.Path, f.Data, parser.AllErrors|parser.ParseComments)
		if err != nil {
			r.Diagnostics = append(r.Diagnostics, Diagnostic{"parser", "PARSE_ERROR", fmt.Sprintf("%s: %s", f.Path, err)})
			continue
		}
		dir := path.Dir(f.Path)
		group := packages[dir]
		if len(group) == 0 {
			directories = append(directories, dir)
		} else if t.Name.Name != group[0].tree.Name.Name && !mixed[dir] {
			mixed[dir] = true
			r.Diagnostics = append(r.Diagnostics, Diagnostic{"parser", "MULTIPLE_PACKAGES", dir + ": conflicting package declarations"})
		}
		p := parsed{f: f, tree: t, set: set, imports: map[string]string{}}
		for _, im := range t.Imports {
			v, _ := strconv.Unquote(im.Path.Value)
			alias := v[strings.LastIndex(v, "/")+1:]
			if im.Name != nil {
				alias = im.Name.Name
			}
			p.imports[alias] = v
			if alias == "." {
				r.Diagnostics = append(r.Diagnostics, Diagnostic{"rules", "DOT_IMPORT", "dot-import symbols are not resolved"})
			}
		}
		packages[dir] = append(group, p)
	}
	ref := detectionSDKForRules(s, ruleset)
	profile := pinnedReentrySourceProfile(s, ref)
	entryBindings := map[Evidence]LocalConstantBinding{}
	for _, proof := range s.localConstantUses {
		if proof.Kind == "ENTRY_SWITCH_CASE" {
			entryBindings[proof.Use] = proof
		}
	}
	if severalGoDirectories(s) && ref.Status != "SDK_MULTIPLE_MODULES_NOT_VERIFIED" {
		for _, pkg := range packageViewsForRules(s, ruleset) {
			for _, proof := range pkg.bindings {
				if proof.Kind == "ENTRY_SWITCH_CASE" {
					entryBindings[proof.Use] = proof
				}
			}
		}
	}
	for _, dir := range directories {
		if mixed[dir] {
			continue
		}
		files := packages[dir]
		indexRules(files)
		policy := s.Policy
		// The existing unqualified policy describes the contract entry package.
		// It cannot authorize applying the same policy to a library's names.
		if len(directories) > 1 && dir != "." {
			policy = Policy{}
		}
		if ruleset == RuleVersion && len(policy.Protected) != 0 {
			var diagnostics []Diagnostic
			policy, diagnostics = bindProtectedMethods(files, policy, entryBindings)
			if len(diagnostics) != 0 {
				r.Coverage[5].Status = "POLICY_BINDING_UNRESOLVED"
				r.Coverage[5].Note = "部分保护策略无法绑定到源码，详见输入诊断。"
				r.Diagnostics = append(r.Diagnostics, diagnostics...)
			}
		}
		for _, p := range files {
			for _, d := range p.tree.Decls {
				if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
					inspectFunction(p, fn, policy, &r, usesRulesR59(ruleset), usesRulesR62(ruleset))
				}
			}
		}
		// Nested module replacements and selected versions are independent.
		if dir == "." || ref.Status != "SDK_MULTIPLE_MODULES_NOT_VERIFIED" {
			senderAttributes := (usesStoreRoleConditions(ruleset) || ruleset == legacyDetectionRulesR19 || ruleset == legacyDetectionRulesR18) && ref.InterfaceSHA == sdkInterface240SHA
			detectionEntryRoutes(files, policy, ref, profile, entryBindings, senderAttributes, usesRulesR62(ruleset), ruleset == RuleVersion, &r)
			scanStoreMapRoles(s, files, policy, ref, entryBindings, usesStoreRoleConditions(ruleset), usesRulesR64(ruleset), &r)
			if usesRulesR26(ruleset) || ruleset == legacyDetectionRulesR25 || ruleset == legacyDetectionRulesR24 || ruleset == legacyDetectionRulesR23 || ruleset == legacyDetectionRulesR22 {
				markDelegatedAuthorityCoverage(s, files, policy, ref, ruleset, &r)
			}
		}
	}
	if len(r.Diagnostics) > 0 {
		for i := range r.Coverage {
			r.Coverage[i].Note += "; diagnostics reduce coverage"
		}
	}
	sort.Slice(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Evidence.File != b.Evidence.File {
			return a.Evidence.File < b.Evidence.File
		}
		if a.Evidence.Start != b.Evidence.Start {
			return a.Evidence.Start < b.Evidence.Start
		}
		return a.Category < b.Category
	})
	return r
}
func (p parsed) symbol(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return p.stableSourceAlias(id)
	}
	se, ok := e.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	if id, ok := se.X.(*ast.Ident); ok && id.Obj == nil {
		if path, exists := p.imports[id.Name]; exists {
			return path + "." + se.Sel.Name
		}
	}
	if inner, ok := se.X.(*ast.SelectorExpr); ok {
		if id, ok := inner.X.(*ast.Ident); ok && id.Obj == nil && inner.Sel.Name == "Instance" && p.imports[id.Name] == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
			return "chainmaker.sdk." + se.Sel.Name
		}
	}
	return ""
}
func (p parsed) add(r *ScanResult, fn *ast.FuncDecl, n ast.Node, c, title, severity, kind, fact, why, pre, fix string) {
	a, b := p.set.Position(n.Pos()), p.set.Position(n.End())
	if a.Offset < 0 || b.Offset > len(p.f.Data) {
		return
	}
	f := Finding{Category: c, Title: title, Severity: severity, Kind: kind, Origin: "RULE", Function: fn.Name.Name, Evidence: Evidence{p.f.Path, a.Offset, b.Offset, a.Line, b.Line, string(p.f.Data[a.Offset:b.Offset])}, Fact: fact, Reason: why, Preconditions: pre, Suggestion: fix, Review: "UNREVIEWED", Verification: "UNVERIFIED"}
	f.ID = FindingID(f)
	for _, old := range r.Findings {
		if old.ID == f.ID {
			return
		}
	}
	r.Findings = append(r.Findings, f)
}
func sdkWrite(sym string) bool {
	return sym == "chainmaker.sdk.PutState" || sym == "chainmaker.sdk.PutStateByte" || sym == "chainmaker.sdk.DelState" || sym == "chainmaker.sdk.PutStateFromKey" || sym == "chainmaker.sdk.PutStateFromKeyByte"
}
func sdkError(sym string) bool {
	return sdkWrite(sym) || strings.HasPrefix(sym, "chainmaker.sdk.GetState")
}
func inspectFunction(p parsed, fn *ast.FuncDecl, policy Policy, r *ScanResult, typedAdvice, policyAdvice bool) {
	add := func(n ast.Node, c, title, sev, kind, fact, why, pre, fix string) {
		p.add(r, fn, n, c, title, sev, kind, fact, why, pre, fix)
	}
	var writes []ast.Node
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			sym := p.symbol(x.Fun)
			if sdkWrite(sym) {
				writes = append(writes, x)
			}
			if sym == "time.Now" || sym == "time.Since" || strings.HasPrefix(sym, "math/rand.") || sym == "crypto/rand.Read" || sym == "crypto/rand.Int" {
				add(x, "CM-G01", "本地时间或随机源调用", "Medium", "EXACT", sym, "发现需要复核的时间/随机源；调用本身不证明影响链上结果。", "核查调用是否参与状态或响应；固定种子还需单独考虑可预测性。", "将需要共识一致的数据显式作为业务输入或使用合适链上下文；不要用交易时间产生安全随机数。")
			}
			if strings.HasPrefix(sym, "net/http.") || strings.HasPrefix(sym, "net.Dial") || strings.HasPrefix(sym, "os/exec.") || map[string]bool{"os.ReadFile": true, "os.WriteFile": true, "os.Open": true, "os.Create": true, "os.Getenv": true, "os.LookupEnv": true, "io/ioutil.ReadFile": true, "io/ioutil.WriteFile": true}[sym] {
				add(x, "CM-G02", "外部环境依赖或副作用", "Medium", "EXACT", sym, "合约执行依赖本机环境、外部服务或进程。", "结果影响业务时可能不一致；沙箱禁止时也可能直接执行失败。", "把外部数据通过受控业务输入提供并验证；持久业务状态使用链状态接口。")
			}
			if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "delete" && id.Obj == nil && len(x.Args) == 2 && globalWrite(x.Args[0], p) {
				add(x, "CM-G03", "删除包级 map 内容", "Medium", "EXACT", "builtin delete mutates package map", "删除操作修改进程内存中的包级 map。", "是否影响业务及实例生命周期仍需核查。", "跨交易数据使用账本状态，并检查删除错误。")
			}
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				if globalWrite(lhs, p) {
					add(x, "CM-G03", "包级可变状态写入", "Medium", "EXACT", "function writes package variable", "包级内存不能作为跨交易可靠持久状态。", "核查该变量是否影响业务；仅只读声明和空结构单例不在此规则内。", "使用局部变量，跨交易数据明确读写链状态。")
				}
			}
			for _, rhs := range x.Rhs {
				call, ok := rhs.(*ast.CallExpr)
				if !ok {
					continue
				}
				sym := p.symbol(call.Fun)
				if sdkError(sym) {
					ignored := false
					if len(x.Rhs) == 1 && len(x.Lhs) > 0 {
						id, ok := x.Lhs[len(x.Lhs)-1].(*ast.Ident)
						ignored = ok && id.Name == "_"
					}
					if ignored {
						add(x, "CM-G04", "关键状态操作错误被丢弃", "Medium", "EXACT", sym+" error discarded", "状态操作失败后仍可能报告成功。", "只检测明确丢弃错误，不证明其他控制流的错误处理充分。", "检查错误并返回 sdk.Error；避免未成功写入却返回成功。")
					}
				}
				if sym == "strconv.Atoi" || sym == "strconv.ParseInt" || sym == "strconv.ParseUint" || sym == "strconv.ParseFloat" {
					numericCheck(p, fn, x, call, policy, r, typedAdvice)
				}
			}
		case *ast.ExprStmt:
			if call, ok := x.X.(*ast.CallExpr); ok && sdkError(p.symbol(call.Fun)) {
				add(x, "CM-G04", "关键状态操作返回值未处理", "Medium", "EXACT", p.symbol(call.Fun), UncheckedSDKReason, UncheckedSDKScope, UncheckedSDKAdvice)
			}
		case *ast.IncDecStmt:
			if globalWrite(x.X, p) {
				add(x, "CM-G03", "包级变量递增或递减", "Medium", "EXACT", "package variable mutation", "业务状态存放于进程内存。", "核查是否影响跨交易行为。", "改为局部计算并显式持久化链状态。")
			}
		}
		return true
	})
	adjacentDiscardedErrors(p, fn, r)
	if guard, protected := policy.Protected[fn.Name.Name]; protected && len(writes) > 0 {
		if _, storeMap := parseStoreMapRole(guard); !storeMap && !guardedBeforeEffects(p, fn, guard) {
			premise, suggestion := "支持有限的只读局部准备语句后执行 if err := guard(); err != nil { return ... }；复杂控制流、未知调用、guard 实现仍需人工审阅。", "在写入前验证链上调用者与业务所有者；鉴权失败立即返回，不信任调用参数中的身份。"
            if policyAdvice {
                premise = fmt.Sprintf("业务策略要求入口 %q 通过鉴权 %q 后才允许执行这项写入。需要核对上层调用是否已经执行等价检查。", fn.Name.Name, guard)
                suggestion = fmt.Sprintf("在受保护操作前执行策略指定的鉴权 %q，沿用其身份与授权条件。鉴权失败立即返回，保留原有状态写入的错误处理。", guard)
            }
            add(writes[0], "CM-G06", "受保护写入口缺少已识别的前置鉴权", "High", "HEURISTIC", "policy requires guard "+guard, "未识别到位于副作用或未知调用之前的约定鉴权结构。", premise, suggestion)
		}
	}
}
func globalWrite(e ast.Expr, p parsed) bool {
	for {
		switch x := e.(type) {
		case *ast.IndexExpr:
			e = x.X
		case *ast.SelectorExpr:
			e = x.X
		default:
			goto root
		}
	}
root:
	id, ok := e.(*ast.Ident)
	if !ok {
		return false
	}
	if p.index != nil && id.Obj != nil && p.index.globals[id.Obj] {
		return true
	}
	for _, d := range p.tree.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.VAR {
			continue
		}
		for _, sp := range g.Specs {
			v := sp.(*ast.ValueSpec)
			for _, name := range v.Names {
				if id.Obj != nil && id.Obj == name.Obj {
					return true
				}
			}
		}
	}
	return false
}
func guardedBeforeEffects(p parsed, fn *ast.FuncDecl, guard string) bool {
	for _, statement := range fn.Body.List {
		if guardStatement(p, fn, statement, guard) {
			return true
		}
		if !readOnlyPreparation(p, statement) {
			return false
		}
	}
	return false
}
func readOnlyPreparation(p parsed, statement ast.Stmt) bool {
	switch s := statement.(type) {
	case *ast.EmptyStmt:
		return true
	case *ast.AssignStmt:
		for _, target := range s.Lhs {
			id, ok := target.(*ast.Ident)
			if !ok || (id.Name != "_" && (s.Tok != token.DEFINE || id.Obj == nil || id.Obj.Decl != s)) {
				return false
			}
		}
		for _, value := range s.Rhs {
			if !readOnlyExpression(p, value) {
				return false
			}
		}
		return true
	case *ast.DeclStmt:
		decl, ok := s.Decl.(*ast.GenDecl)
		if !ok || (decl.Tok != token.VAR && decl.Tok != token.CONST) {
			return false
		}
		for _, spec := range decl.Specs {
			value, ok := spec.(*ast.ValueSpec)
			if !ok {
				return false
			}
			for _, expr := range value.Values {
				if !readOnlyExpression(p, expr) {
					return false
				}
			}
		}
		return true
	}
	return false
}
func readOnlyExpression(p parsed, expression ast.Expr) bool {
	return readOnlyExpressionDepth(p, expression, 0)
}
func readOnlyExpressionDepth(p parsed, expression ast.Expr, depth int) bool {
	if depth > 2 {
		return false
	}
	switch e := expression.(type) {
	case *ast.Ident, *ast.BasicLit:
		return true
	case *ast.ParenExpr:
		return readOnlyExpressionDepth(p, e.X, depth)
	case *ast.SelectorExpr:
		return readOnlyExpressionDepth(p, e.X, depth)
	case *ast.IndexExpr:
		return readOnlyExpressionDepth(p, e.X, depth) && readOnlyExpressionDepth(p, e.Index, depth)
	case *ast.UnaryExpr:
		return e.Op != token.ARROW && readOnlyExpressionDepth(p, e.X, depth)
	case *ast.BinaryExpr:
		return readOnlyExpressionDepth(p, e.X, depth) && readOnlyExpressionDepth(p, e.Y, depth)
	case *ast.CallExpr:
		sym := p.symbol(e.Fun)
		allowed := map[string]bool{"chainmaker.sdk.GetArgs": true, "chainmaker.sdk.GetState": true, "chainmaker.sdk.GetStateByte": true, "chainmaker.sdk.GetSenderPk": true, "chainmaker.sdk.GetSenderOrgId": true, "chainmaker.sdk.GetSenderRole": true}[sym]
		if id, ok := e.Fun.(*ast.Ident); ok && id.Obj == nil {
			allowed = map[string]bool{"len": true, "cap": true, "string": true}[id.Name]
		}
		if !allowed {
			return p.singleReturnReadOnlyHelper(e, depth)
		}
		for _, argument := range e.Args {
			if !readOnlyExpressionDepth(p, argument, depth) {
				return false
			}
		}
		return true
	}
	return false
}
func guardStatement(p parsed, fn *ast.FuncDecl, statement ast.Stmt, guard string) bool {
	if guard == "" {
		return false
	}
	s, ok := statement.(*ast.IfStmt)
	if !ok || s.Else != nil {
		return false
	}
	a, ok := s.Init.(*ast.AssignStmt)
	if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
		return false
	}
	id, ok := a.Lhs[0].(*ast.Ident)
	if !ok || id.Name == "_" {
		return false
	}
	c, ok := a.Rhs[0].(*ast.CallExpr)
	if !ok || len(c.Args) != 0 {
		return false
	}
	if !p.matchesGuard(fn, c.Fun, guard) {
		return false
	}
	if info, found := p.guardDefinition(fn, c.Fun); found && obviousFakeGuard(info) {
		return false
	}
	cond, ok := s.Cond.(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ {
		return false
	}
	left, lok := cond.X.(*ast.Ident)
	right, rok := cond.Y.(*ast.Ident)
	if !lok || !rok || left.Obj != id.Obj || left.Name != id.Name || right.Name != "nil" || right.Obj != nil {
		return false
	}
	if len(s.Body.List) != 1 {
		return false
	}
	ret, ok := s.Body.List[0].(*ast.ReturnStmt)
	if !ok {
		return false
	}
	for _, expr := range ret.Results {
		safe := true
		ast.Inspect(expr, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if p.symbol(call.Fun) == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk.Error" {
				return true
			}
			if selector, ok := call.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "Error" && len(call.Args) == 0 {
				if variable, ok := selector.X.(*ast.Ident); ok && variable.Obj == id.Obj {
					return true
				}
			}
			safe = false
			return false
		})
		if !safe {
			return false
		}
	}
	return true
}
func numericCheck(p parsed, fn *ast.FuncDecl, a *ast.AssignStmt, c *ast.CallExpr, policy Policy, r *ScanResult, typedAdvice bool) {
	if len(a.Lhs) < 2 {
		return
	}
	errID, ok := a.Lhs[len(a.Lhs)-1].(*ast.Ident)
	if !ok {
		return
	}
	if errID.Name == "_" {
		if typedAdvice && isIntegerParser(p.symbol(c.Fun)) {
            reason, pre, fix := integerParseAdvice(fn, a)
            p.add(r, fn, a, "CM-G05", "数值解析错误被丢弃", "Medium", "EXACT", p.symbol(c.Fun), reason, pre, fix)
            return
        }
        p.add(r, fn, a, "CM-G05", "数值解析错误被丢弃", "Medium", "EXACT", p.symbol(c.Fun), "解析错误被忽略，错误对应的零值或边界值仍可能被继续使用。", "语法错误与溢出返回值不同；浮点 NaN/Inf 还需单独检查。", "检查解析错误；按业务要求校验范围，浮点输入还需拒绝非有限值。")
		return
	}
	// Missing business-range checks are heuristic and only enabled by an explicit policy.
	value, ok := a.Lhs[0].(*ast.Ident)
	if !ok {
		return
	}
	bounds, exists := policy.Numeric[value.Name]
	if !exists {
		return
	}
	if !orderedNumericGuards(p, fn, a, value, errID, bounds, p.symbol(c.Fun) == "strconv.ParseFloat") {
		if typedAdvice && isIntegerParser(p.symbol(c.Fun)) {
            p.add(r, fn, a, "CM-G05", "未识别到完整的前置数值保护", "Medium", "HEURISTIC", fmt.Sprintf("%s requires parse-error rejection and [%d,%d]", value.Name, bounds.Min, bounds.Max), "当前路径未识别到同一整数的解析错误处理和完整上下界检查。", "规则只识别有限的前置检查，其他分支或被调用函数仍需核对。", "核实已有检查，在业务使用前处理解析错误并校验策略声明的整数范围，保留合法边界值。")
            return
        }
        p.add(r, fn, a, "CM-G05", "未识别到完整的前置数值保护", "Medium", "HEURISTIC", fmt.Sprintf("%s requires parse-error rejection and [%d,%d]", value.Name, bounds.Min, bounds.Max), "未识别到同一变量的解析错误、上下界或浮点 NaN 拒绝条件。", "支持有限顶层顺序结构；条件中未知调用、重赋值和复杂分支会保留复核提示。", "在业务使用或写入前处理解析错误并拒绝越界；浮点还需拒绝 NaN，有限上下界同时约束 Inf。")
	}
}

const UncheckedSDKReason = "调用结果未被读取，失败可能被忽略。"
const UncheckedSDKScope = "限定已知状态接口调用。"
const UncheckedSDKAdvice = "接收并检查错误，再决定业务成功响应。"
