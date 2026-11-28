package audit

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/token"
	"strconv"
	"strings"
)

const EnvironmentPolicy241 = "source-effective-environment-condition/1.0"

type EnvironmentSample241 struct {
	Present bool   `json:"present"`
	Raw     string `json:"raw_value"`
	Output  string `json:"helper_output"`
}
type EnvironmentContract241 struct {
	Actor                string                 `json:"actor"`
	Policy               string                 `json:"policy"`
	SourceDigest         string                 `json:"source_digest"`
	BusinessPolicyDigest string                 `json:"business_policy_digest"`
	ID                   string                 `json:"contract_id"`
	Kind                 string                 `json:"kind"`
	Helper               string                 `json:"helper"`
	Key                  string                 `json:"environment_key"`
	Selector             string                 `json:"equality_literal"`
	Equal                string                 `json:"equal_branch_output"`
	Other                string                 `json:"other_branch_output"`
	Fallback             string                 `json:"absent_fallback"`
	Function             Evidence               `json:"helper_evidence"`
	Read                 Evidence               `json:"environment_read"`
	Branch               Evidence               `json:"branch_evidence"`
	Condition            string                 `json:"effective_difference_condition"`
	Positive             []EnvironmentSample241 `json:"different_output_witness"`
	Countermodel         []EnvironmentSample241 `json:"raw_or_presence_different_same_output"`
	Scope                string                 `json:"scope"`
}
type EnvironmentBinding241 struct {
	Actor    string                 `json:"actor"`
	Contract EnvironmentContract241 `json:"source_contract"`
	Incoming string                 `json:"incoming_preconditions"`
	Text     string                 `json:"rendered_preconditions"`
	Scope    string                 `json:"scope"`
}

func oneStringReturn241(stmt ast.Stmt) (string, bool) {
	r, ok := stmt.(*ast.ReturnStmt)
	if !ok || len(r.Results) != 1 {
		return "", false
	}
	v, ok := literalString(r.Results[0])
	return v, ok && len(v) <= 256
}
func otherString241(value, seed string) string {
	for seed == value {
		seed += "#"
	}
	return seed
}
func (c EnvironmentContract241) sample(raw string, present bool) EnvironmentSample241 {
	out := raw
	if c.Kind == "lookup_fallback" {
		if !present {
			out = c.Fallback
		}
	} else {
		if !present {
			raw = ""
		}
		out = c.Other
		if raw == c.Selector {
			out = c.Equal
		}
	}
	return EnvironmentSample241{present, raw, out}
}

// This evaluates two closed source grammars as data. It does not invoke os,
// methods, SDKs or user code, resolve call reachability or certify whole prose.
func environmentContract241(s Snapshot, f Finding) *EnvironmentContract241 {
	if !s.effectiveConditions241 || f.Category != "CM-G02" || !sourceFixPins217(s) || !sourcePolicyPins241(s) || Hash(JSON(s.Manifest)) != s.Digest || ValidateEvidence(s, f.Evidence) != nil {
		return nil
	}
	x := s.sdkPathIndex222
	if x == nil || x.digest != s.Digest {
		return nil
	}
	var owner *factFunction
	for i, fn := range x.functions {
		e := fn.unit.evidence(fn.decl)
		if e.File == f.Evidence.File && e.Start <= f.Evidence.Start && f.Evidence.End <= e.End {
			if owner != nil {
				return nil
			}
			copy := x.functions[i]
			owner = &copy
		}
	}
	if owner == nil || owner.decl.Type.Params.NumFields() != 0 || !stringResult211(owner.decl) || !pathBody222(*owner) {
		return nil
	}
	fn := *owner
	body := fn.decl.Body.List
	c := &EnvironmentContract241{Actor: "HOST_SOURCE_FINITE_ENVIRONMENT_VERIFIER", Policy: EnvironmentPolicy241, SourceDigest: s.Digest, BusinessPolicyDigest: Hash(JSON(s.Policy)), Helper: fn.decl.Name.Name, Function: fn.unit.evidence(fn.decl), Scope: "Closed zero-argument string-helper grammar and one canonical environment read, interpreted only as data. Conditions concern this helper's output with other inputs fixed and normal completion assumed. No call-chain, SDK result, actual environment, source execution, storage/commit, whole-report semantics or patch approval is proved."}
	if len(body) == 2 {
		g, ok := body[0].(*ast.IfStmt)
		if !ok || g.Init != nil || g.Else != nil || len(g.Body.List) != 1 {
			return nil
		}
		b, ok := g.Cond.(*ast.BinaryExpr)
		if !ok || (b.Op != token.EQL && b.Op != token.NEQ) {
			return nil
		}
		var call *ast.CallExpr
		var literal string
		valid := false
		for _, p := range [][2]ast.Expr{{b.X, b.Y}, {b.Y, b.X}} {
			candidate, ok := p[0].(*ast.CallExpr)
			if !ok || candidate.Ellipsis.IsValid() || len(candidate.Args) != 1 || !packageCall211(candidate, fn.unit, "os", "Getenv") {
				continue
			}
			v, ok := literalString(p[1])
			if ok && len(v) <= 256 {
				call, literal, valid = candidate, v, true
			}
		}
		if !valid {
			return nil
		}
		key, ok := literalString(call.Args[0])
		if !ok || len(key) == 0 || len(key) > 128 {
			return nil
		}
		yes, ok := oneStringReturn241(g.Body.List[0])
		if !ok {
			return nil
		}
		no, ok := oneStringReturn241(body[1])
		if !ok || yes == no {
			return nil
		}
		if b.Op == token.NEQ {
			yes, no = no, yes
		}
		c.Kind, c.Key, c.Selector, c.Equal, c.Other = "getenv_equality_branch", key, literal, yes, no
		c.Read = fn.unit.evidence(call)
		c.Branch = fn.unit.evidence(g)
		c.Condition = fmt.Sprintf("两节点Getenv(%s)的值须分别位于“等于%s”和“不等于%s”两个分支；未设置按空字符串处理", strconv.Quote(key), strconv.Quote(literal), strconv.Quote(literal))
		a := otherString241(literal, "__audit_other_A__")
		z := otherString241(literal, "__audit_other_B__")
		if a == z {
			return nil
		}
		c.Positive = []EnvironmentSample241{c.sample(literal, true), c.sample(a, true)}
		c.Countermodel = []EnvironmentSample241{c.sample(a, true), c.sample(z, true)}
	} else if len(body) == 3 {
		a, ok := body[0].(*ast.AssignStmt)
		if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 2 || len(a.Rhs) != 1 {
			return nil
		}
		value, ok := a.Lhs[0].(*ast.Ident)
		if !ok || value.Name == "_" || value.Obj == nil || value.Obj.Decl != a {
			return nil
		}
		present, ok := a.Lhs[1].(*ast.Ident)
		if !ok || present.Name == "_" || present.Obj == nil || present.Obj.Decl != a || present.Obj == value.Obj {
			return nil
		}
		call, ok := a.Rhs[0].(*ast.CallExpr)
		if !ok || call.Ellipsis.IsValid() || len(call.Args) != 1 || !packageCall211(call, fn.unit, "os", "LookupEnv") {
			return nil
		}
		key, ok := literalString(call.Args[0])
		if !ok || len(key) == 0 || len(key) > 128 {
			return nil
		}
		g, ok := body[1].(*ast.IfStmt)
		if !ok || g.Init != nil || g.Else != nil || len(g.Body.List) != 1 {
			return nil
		}
		not, ok := g.Cond.(*ast.UnaryExpr)
		if !ok || not.Op != token.NOT || !sameID211(not.X, present) {
			return nil
		}
		fallback, ok := oneStringReturn241(g.Body.List[0])
		if !ok {
			return nil
		}
		tail, ok := body[2].(*ast.ReturnStmt)
		if !ok || len(tail.Results) != 1 || !sameID211(tail.Results[0], value) {
			return nil
		}
		c.Kind, c.Key, c.Fallback = "lookup_fallback", key, fallback
		c.Read = fn.unit.evidence(call)
		c.Branch = fn.unit.evidence(g)
		c.Condition = fmt.Sprintf("两节点LookupEnv(%s)按源码将未设置映射为%s后，实际返回的有效字符串须不同", strconv.Quote(key), strconv.Quote(fallback))
		c.Positive = []EnvironmentSample241{c.sample("", false), c.sample(otherString241(fallback, "__audit_other__"), true)}
		c.Countermodel = []EnvironmentSample241{c.sample("", false), c.sample(fallback, true)}
	} else {
		return nil
	}
	for _, e := range []Evidence{c.Function, c.Read, c.Branch} {
		if ValidateEvidence(s, e) != nil {
			return nil
		}
	}
	if !factOverlaps(c.Read, f.Evidence) || c.Positive[0].Output == c.Positive[1].Output || c.Countermodel[0].Output != c.Countermodel[1].Output {
		return nil
	}
	c.ID = "env_" + Hash(JSON(c))[:32]
	return c
}
func environmentBinding241(s Snapshot, f Finding) *EnvironmentBinding241 {
	if strings.TrimSpace(f.Preconditions) == "" || len(f.Preconditions) > 6000 {
		return nil
	}
	c := environmentContract241(s, f)
	if c == nil {
		return nil
	}
	line := fmt.Sprintf("程序核对的输出差异条件（%s）：若断言此处%s在两节点返回不同前缀/有效输出，%s。原始值不同或存在性不同本身不足以保证这一效果；源码反例的两个有效输出均为%s。该条件只限定此helper的输出差异；环境依赖或策略违例本身不要求两节点实际输出不同。调用路径、SDK结果及实际落账须另外核验。", c.ID, c.Helper, c.Condition, strconv.Quote(c.Countermodel[0].Output))
	text := f.Preconditions
	if !strings.HasSuffix(text, line) {
		text = "模型原前提（仍需复核）：" + text + "\n" + line
	}
	if len(text) > 7200 {
		return nil
	}
	return &EnvironmentBinding241{Actor: "HOST_SOURCE_VERIFIER", Contract: *c, Incoming: f.Preconditions, Text: text, Scope: "Preserves incoming text as unapproved data and separately qualifies helper-output difference claims by a closed source condition. Does not approve the original prose, require cross-node divergence for the underlying risk category, execute source, or verify a patch."}
}

func sourcePolicyPins241(s Snapshot) bool {
	var actual Policy
	seen := false
	for _, file := range s.Manifest.Files {
		if file.Path == "audit-policy.json" {
			if seen || json.Unmarshal(file.Data, &actual) != nil {
				return false
			}
			seen = true
		}
	}
	return Hash(JSON(actual)) == Hash(JSON(s.Policy))
}
