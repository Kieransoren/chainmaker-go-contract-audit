package audit

import (
	"go/ast"
	"reflect"
	"sort"
	"strings"
)

const storeRolePathPresent = "STOREMAP_AUTHORITY_BOUND_TO_WRITE"
const storeRolePathMissing = "STOREMAP_AUTHORITY_NOT_ENFORCED"

type StoreRoleProof struct {
	ObjectInput      *Evidence          `json:"protected_argument_input,omitempty"`
	Policy           StoreMapRolePolicy `json:"policy"`
	SDKSourceSHA     string             `json:"sdk_storemap_source_sha256"`
	SDKModuleSum     string             `json:"sdk_module_sum"`
	UtilityModuleSum string             `json:"utility_module_sum,omitempty"`
	WriteConstructor Evidence           `json:"write_map_constructor"`
	RoleConstructor  *Evidence          `json:"authority_map_constructor,omitempty"`
	Guards           []Evidence         `json:"preceding_error_returns"`
	Scope            string             `json:"scope"`
}

const storeRoleScope = "One selected entry and its first policy-selected StoreMap Set on the supported source continuation. Requires matching initialized map metadata and authority state. StoreMap construction can write its own metadata. Runtime caller identity, state changes and deployment policy require separate evidence."

func scanStoreMapRoles(source Snapshot, files []parsed, policy Policy, ref SDKReference, bindings map[Evidence]LocalConstantBinding, describe, objectKeys bool, result *ScanResult) {
	roles := storeMapRoles(policy)
	if len(roles) == 0 {
		return
	}
	names := make([]string, 0, len(roles))
	for name := range roles {
		names = append(names, name)
	}
	sort.Strings(names)
	canonical := ref.Status == "DECLARED_VERSION_MATCH" && ref.DeclaredVersion == "v2.3.2" &&
		ref.Methods["Sender"] == "Sender() (string, error)" &&
		Hash(storeMapSDK232) == storeRoleSDKSourceSHA && storeRolePinnedModule(source, storeRoleSDK, "v2.3.2", storeRoleSDKSum) &&
		storeRolePackageStable(files)
	utilities := storeRolePinnedModule(source, storeRoleUtilities, storeRoleUtilityVersion, storeRoleUtilitySum)
	for _, entry := range names {
		role := roles[entry]
		objectPolicy := strings.HasPrefix(role.ProtectedKey, "$")
		if canonical && (!objectPolicy || (objectKeys && ref.Methods[role.Identity] == role.Identity+"() (string, error)")) && storeRoleEntry(files, entry, role, ref, bindings, utilities, describe, result) {
			continue
		}
		result.Coverage[5].Status = "NEEDS_SOURCE_REVIEW"
		result.Diagnostics = append(result.Diagnostics, Diagnostic{"rules", "STOREMAP_ROLE_PATH_UNRESOLVED",
			entry + ": 无法核实策略限定的调用路径或 SDK 依赖，需核对源码。"})
	}
}

func storeRolePackageStable(files []parsed) bool {
	for _, p := range files {
		if !unconditionalGoFile(p.f, p.set.Position(p.tree.Package).Offset) || p.imports["."] != "" {
			return false
		}
		for _, name := range []string{"string", "byte", "len", "nil"} {
			if p.tree.Scope.Lookup(name) != nil {
				return false
			}
		}
	}
	return true
}

func storeRoleEntry(files []parsed, entry string, policy StoreMapRolePolicy, ref SDKReference, bindings map[Evidence]LocalConstantBinding, utilities, describe bool, result *ScanResult) bool {
	var router ruleFunction
	for _, p := range files {
		for _, declaration := range p.tree.Decls {
			fn, ok := declaration.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "InvokeContract" || len(entryCaseSelectors(p)) == 0 || fn.Body == nil || len(fn.Body.List) == 0 {
				continue
			}
			if receiverType(fn) == "" || len(fn.Type.Params.List) != 1 || len(fn.Type.Params.List[0].Names) != 1 ||
				!responseType222(factFunction{&factUnit{p.f, p.tree, p.set, p.imports}, fn}) {
				continue
			}
			if router.fn != nil {
				return false
			}
			router = ruleFunction{p, fn}
		}
	}
	if router.fn == nil {
		return false
	}
	p, fn := router.p, router.fn
	body := fn.Body.List
	switcher, ok := body[len(body)-1].(*ast.SwitchStmt)
	if !ok || switcher.Init != nil || !sameID211(switcher.Tag, fn.Type.Params.List[0].Names[0]) {
		return false
	}
	flow := storeRoleFlow{owner: router, policy: policy, utilities: utilities, describe: describe, values: map[*ast.Object]storeRoleValue{}}
	if strings.HasPrefix(policy.ProtectedKey, "$") {
		budget := 512
		flow.object = &objectRoleTrace{remaining: &budget}
	}
	if !flow.setupParameters() || !flow.prefix(body[:len(body)-1]) {
		return false
	}
	var arm *ast.CaseClause
	var selected ast.Expr
	for _, n := range switcher.Body.List {
		c := n.(*ast.CaseClause)
		for _, label := range c.List {
			text, known := literalString(label)
			if !known {
				proof := bindings[detectionEvidence(p, label)]
				text, known = proof.Value, proof.ID != ""
			}
			if known && text == entry {
				if arm != nil {
					return false
				}
				arm, selected = c, label
			}
		}
	}
	if arm == nil || len(arm.List) != 1 || len(arm.Body) == 0 || !flow.prefix(arm.Body[:len(arm.Body)-1]) {
		return false
	}
	returned, ok := arm.Body[len(arm.Body)-1].(*ast.ReturnStmt)
	if !ok || len(returned.Results) != 1 {
		return false
	}
	call, ok := returned.Results[0].(*ast.CallExpr)
	if !ok || call.Ellipsis.IsValid() {
		return false
	}
	handler, known := p.guardDefinition(fn, call.Fun)
	if !known || handler.fn.Body == nil || handler.fn == fn || handler.fn.Type.TypeParams != nil ||
		len(handler.fn.Body.List) > 80 || handler.fn.Type.Params.NumFields() != len(call.Args) {
		return false
	}
	i := 0
	for _, field := range handler.fn.Type.Params.List {
		for range field.Names {
			if flow.value(call.Args[i]).kind != storeRoleTypedName(handler.p, field.Type) {
				return false
			}
			i++
		}
	}
	if i != len(call.Args) {
		return false
	}
	at := detectionEvidence(p, selected)
	route := []Evidence{at, detectionEvidence(p, call)}
	if flow.object != nil {
		child, ok := flow.objectChild(call)
		if !ok || !child.objectResponseFunction() {
			return false
		}
		return storeRoleWalk(child, entry, ref, route, bindings[at].ID, result)
	}
	return storeRoleHandler(handler, entry, ref, route, bindings[at].ID, flow, result)
}

func storeRoleHandler(handler ruleFunction, entry string, ref SDKReference, route []Evidence, bindingID string, prefix storeRoleFlow, result *ScanResult) bool {
	flow := storeRoleFlow{owner: handler, policy: prefix.policy, utilities: prefix.utilities, describe: prefix.describe,
		values: map[*ast.Object]storeRoleValue{}, checked: prefix.checked, conditions: prefix.conditions}
	if !flow.setupParameters() {
		return false
	}
	return storeRoleWalk(flow, entry, ref, route, bindingID, result)
}

func storeRoleWalk(flow storeRoleFlow, entry string, ref SDKReference, route []Evidence, bindingID string, result *ScanResult) bool {
	handler := flow.owner
	statements := handler.fn.Body.List
	for i := 0; i < len(statements); {
		if write, ctor := flow.protectedWrite(statements[i]); write != nil {
			proof := &StoreRoleProof{Policy: flow.policy, SDKSourceSHA: storeRoleSDKSourceSHA, SDKModuleSum: storeRoleSDKSum,
				WriteConstructor: ctor, Guards: flow.checked, Scope: storeRoleScope}
			if flow.utilities {
				proof.UtilityModuleSum = storeRoleUtilitySum
			}
			at := detectionEvidence(handler.p, write)
			if flow.object != nil {
				input := flow.objectMapKey(write.Args[0]).input
				proof.ObjectInput = &input
			}
			path := SecurityPath{Category: "CM-G06", Entry: entry, EntryBindingID: bindingID, Status: storeRolePathPresent,
				SDKVersion: ref.DeclaredVersion, SDKInterfaceSHA: ref.InterfaceSHA, Route: route, Effects: []Evidence{at}, StoreRole: proof}
			if flow.authority != nil {
				proof.RoleConstructor = &flow.authorityCtor
				path.Authorities = []AuthorityBinding{*flow.authority}
			} else {
				path.Status = storeRolePathMissing
				path.FindingID = FindingID(Finding{Category: path.Category, Evidence: at})
				preconditions := "入口与本地辅助函数的前置参数、读取及运算校验需通过，且账本映射按策略正确初始化。链级权限与调用结果仍需独立核对。"
				if flow.describe {
					preconditions = "沿已定位的源码路径到达目标写调用，须满足以下条件。" +
						strings.Join(flow.conditions, "。") + "。账本映射的初始化和链级权限依赖部署配置。实际调用结果和账本提交仍需独立核对。"
				}
				reason := "已定位从声明入口到受保护 StoreMap 写调用的源码路径。该路径在写入前未执行策略指定的当前调用者与账本管理员比较。"
				advice := "在受保护写入前读取策略指定的账本角色并校验当前 SDK 调用者。身份读取、角色读取或比对失败时返回，保留原业务校验与写操作错误处理。"
				if flow.object != nil {
					reason, advice = objectRoleWording(flow.policy)
				}
				handler.p.add(result, handler.fn, write, "CM-G06", "受保护业务写入前缺少策略要求的账本角色检查",
					"Medium", "HEURISTIC", "version-pinned StoreMap call before required role comparison",
					reason,
					preconditions,
					advice)
			}
			result.SecurityPaths = append(result.SecurityPaths, path)
			return true
		}
		if flow.object != nil {
			if call := objectAssignedCall(statements[i]); call != nil {
				if child, ok := flow.objectChild(call); ok && child.objectErrorFunction() {
					// A helper returning an error may contain writes. Stop at this call
					// even when its body cannot be proved, instead of skipping its effects.
					return storeRoleWalk(child, entry, ref, append(route, detectionEvidence(handler.p, call)), bindingID, result)
				}
			}
		}
		next, ok := flow.step(statements, i)
		if !ok {
			return false
		}
		i = next
	}
	return false
}

func storeRoleSourcePreconditions(scan ScanResult) map[string]string {
	authorized := make(map[string]string)
	for _, row := range scan.SecurityPaths {
		if row.Status == storeRolePathMissing && row.FindingID != "" {
			authorized[row.FindingID] = ""
		}
	}
	for _, finding := range scan.Findings {
		if _, ok := authorized[finding.ID]; ok {
			authorized[finding.ID] = finding.Preconditions
		}
	}
	return authorized
}

func validateStoreRolePaths(s Snapshot, r Report) bool {
	if len(storeMapRoles(s.Policy)) == 0 {
		for _, path := range r.Quality.SecurityPaths {
			if path.StoreRole != nil || strings.HasPrefix(path.Status, "STOREMAP_AUTHORITY_") {
				return false
			}
		}
		return true
	}
	extract := func(paths []SecurityPath) []SecurityPath {
		var selected []SecurityPath
		for _, path := range paths {
			if path.StoreRole != nil || strings.HasPrefix(path.Status, "STOREMAP_AUTHORITY_") {
				selected = append(selected, path)
			}
		}
		return selected
	}
	return reflect.DeepEqual(extract(Scan(s).SecurityPaths), extract(r.Quality.SecurityPaths))
}

func matchingStoreRole(paths []SecurityPath, f Finding) *SecurityPath {
	if f.Category != "CM-G06" {
		return nil
	}
	for i := range paths {
		row := &paths[i]
		if row.StoreRole != nil && len(row.Effects) == 1 && factOverlaps(row.Effects[0], f.Evidence) {
			return row
		}
	}
	return nil
}
