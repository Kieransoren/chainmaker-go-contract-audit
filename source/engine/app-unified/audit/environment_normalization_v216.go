package audit

import (
	"go/ast"
	"go/token"
	"regexp"
	"strings"
)

const EnvironmentNormalizationPolicy216 = "source-environment-effective-value/1.0"

// Source-bound countermodels qualify sufficient output-difference conditions;
// they do not claim that unequal raw values are an unnecessary condition.
type EnvironmentNormalizationWitness216 struct {
	Actor          string                 `json:"actor"`
	Policy         string                 `json:"policy"`
	SourceDigest   string                 `json:"source_digest"`
	Field          string                 `json:"field"`
	Text           string                 `json:"current_proposed_text"`
	Dependency     SourceSDKDependency216 `json:"source_dependency"`
	EnvironmentKey string                 `json:"environment_key"`
	Normalizer     Evidence               `json:"normalizer_evidence"`
	RawInput       string                 `json:"fixed_current_input"`
	EnvironmentA   string                 `json:"raw_environment_a"`
	EnvironmentB   string                 `json:"raw_environment_b"`
	EffectiveA     string                 `json:"effective_environment_a"`
	EffectiveB     string                 `json:"effective_environment_b"`
	HelperA        string                 `json:"helper_result_a"`
	HelperB        string                 `json:"helper_result_b"`
	Check          string                 `json:"check"`
	Scope          string                 `json:"scope"`
}

var environmentDifference216 = regexp.MustCompile(`环境(?:变量|字符串|原始值|有效值|值)?[^。；;\n]{0,48}(?:不同|不相同|不一致)`)
var effectiveEnvironmentDifference216 = regexp.MustCompile(`((?:[A-Za-z_][A-Za-z0-9_]*[ \t]*\.[ \t]*)?TrimSpace(?:\(\))?[ \t]*(?:(?:处理|归一化|规范化)[ \t]*)?后(?:的)?|去除(?:首尾|两端)空白后(?:的)?|环境有效值|有效环境值)[^。；;\n]{0,48}(?:不同|不相同|不一致)`)
var environmentConditionHedge216 = regexp.MustCompile(`可能|也许|或许|未必|不一定|无论|不要求|无需|无须|不必`)

func effectiveDifferenceSpecified216(text string, u *factUnit) bool {
	for _, m := range effectiveEnvironmentDifference216.FindAllStringSubmatchIndex(text, 16) {
		term := text[m[2]:m[3]]
		if dot := strings.Index(term, "."); dot >= 0 {
			alias := strings.TrimSpace(term[:dot])
			if u.imports[alias] != "strings" {
				continue
			}
		}
		if immediateNegation207(text[:m[0]]) || environmentConditionHedge216.MatchString(text[m[0]:m[1]]) || !runtimeTextAssertedForSource215(Snapshot{runtimePolarity215: true}, text, m[0], m[1]) {
			continue
		}
		return true
	}
	return false
}

// The evaluator admits only the current string parameter, one canonical
// TrimSpace(Getenv(literal)) value, string literals, parentheses and +.
// It neither executes supplied code nor generalizes arbitrary helper behavior.
type environmentExpression216 struct {
	unit                            *factUnit
	parameter                       *ast.Ident
	local                           *ast.Ident
	normalizer                      *ast.CallExpr
	key                             string
	nodes, rawUses, environmentUses int
}

func normalizedEnvironmentRead216(e ast.Expr, u *factUnit) (*ast.CallExpr, string, bool) {
	c, ok := e.(*ast.CallExpr)
	if !ok || c.Ellipsis.IsValid() || len(c.Args) != 1 || !packageCall211(c, u, "strings", "TrimSpace") {
		return nil, "", false
	}
	read, ok := c.Args[0].(*ast.CallExpr)
	if !ok || read.Ellipsis.IsValid() || len(read.Args) != 1 || !packageCall211(read, u, "os", "Getenv") {
		return nil, "", false
	}
	key, ok := literalString(read.Args[0])
	return c, key, ok && len(key) > 0 && len(key) <= 128
}

func (v *environmentExpression216) evaluate(e ast.Expr, raw, env string) (string, bool) {
	v.nodes++
	if v.nodes > 32 {
		return "", false
	}
	switch n := e.(type) {
	case *ast.ParenExpr:
		return v.evaluate(n.X, raw, env)
	case *ast.BasicLit:
		s, ok := literalString(n)
		return s, ok && len(s) <= 128
	case *ast.Ident:
		if sameID211(n, v.parameter) {
			v.rawUses++
			return raw, true
		}
		if v.local != nil && sameID211(n, v.local) {
			v.environmentUses++
			return strings.TrimSpace(env), true
		}
	case *ast.CallExpr:
		c, key, ok := normalizedEnvironmentRead216(n, v.unit)
		if ok && (v.normalizer == nil || v.normalizer == c) {
			v.normalizer = c
			v.key = key
			v.environmentUses++
			return strings.TrimSpace(env), true
		}
	case *ast.BinaryExpr:
		if n.Op != token.ADD {
			return "", false
		}
		a, ok := v.evaluate(n.X, raw, env)
		if !ok {
			return "", false
		}
		b, ok := v.evaluate(n.Y, raw, env)
		return a + b, ok && len(a)+len(b) <= 4096
	}
	return "", false
}

func environmentFunction216(s Snapshot, d *SourceSDKDependency216) (factFunction, bool) {
	var x *flowIndex211
	if a := s.closedFlowAnalysis211; a != nil && a.SourceDigest == s.Digest {
		x = a.index
	}
	if x == nil {
		x = indexFlows211(s)
	}
	if x == nil {
		return factFunction{}, false
	}
	for _, fn := range x.ordered {
		e := fn.unit.evidence(fn.decl)
		if e == d.HelperEvidence {
			return fn, true
		}
	}
	return factFunction{}, false
}

func environmentNormalizationWitnesses216(s Snapshot, f Finding, basis string) []EnvironmentNormalizationWitness216 {
	if !s.sourceDependencies216 || f.Category != "CM-G02" || len(f.Preconditions) > 8192 || !environmentDifference216.MatchString(f.Preconditions) {
		return nil
	}
	d := sourceSDKDependency216(s, f)
	if d == nil {
		return nil
	}
	fn, ok := environmentFunction216(s, d)
	if !ok || effectiveDifferenceSpecified216(f.Preconditions, fn.unit) {
		return nil
	}
	param, ok := stringParameter211(fn.decl)
	if !ok || !stringResult211(fn.decl) {
		return nil
	}
	body := fn.decl.Body.List
	if len(body) < 1 || len(body) > 2 {
		return nil
	}
	v := environmentExpression216{unit: fn.unit, parameter: param}
	if len(body) == 2 {
		a, ok := body[0].(*ast.AssignStmt)
		if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
			return nil
		}
		id, ok := a.Lhs[0].(*ast.Ident)
		if !ok || !newLocalBinding212(id, a, param) {
			return nil
		}
		c, key, ok := normalizedEnvironmentRead216(a.Rhs[0], fn.unit)
		if !ok {
			return nil
		}
		v.local = id
		v.normalizer = c
		v.key = key
	}
	ret, ok := body[len(body)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return nil
	}
	a, ok := v.evaluate(ret.Results[0], "entry", "north")
	if !ok || v.rawUses != 1 || v.environmentUses != 1 || v.normalizer == nil {
		return nil
	}
	v.nodes = 0
	v.rawUses = 0
	v.environmentUses = 0
	b, ok := v.evaluate(ret.Results[0], "entry", " north ")
	if !ok || v.rawUses != 1 || v.environmentUses != 1 || a != b {
		return nil
	}
	e := fn.unit.evidence(v.normalizer)
	if ValidateEvidence(s, e) != nil {
		return nil
	}
	return []EnvironmentNormalizationWitness216{{Actor: "HOST_SOURCE_ENVIRONMENT_COUNTERMODEL_REVIEWER", Policy: EnvironmentNormalizationPolicy216, SourceDigest: s.Digest, Field: "preconditions", Text: f.Preconditions, Dependency: *d, EnvironmentKey: v.key, Normalizer: e, RawInput: "entry", EnvironmentA: "north", EnvironmentB: " north ", EffectiveA: "north", EffectiveB: "north", HelperA: a, HelperB: b, Check: "SOURCE_ENV_EFFECTIVE_DIFFERENCE_UNSPECIFIED", Scope: "Finite source-bound countermodel: unequal raw environment strings are not a sufficient output-difference condition for this canonical TrimSpace/Getenv string-concatenation grammar. Hold the current input fixed, assume normal helper completion and the shown SDK nil-error branch; equal normalized values produce equal helper results. Specify an actual effective-value difference or a concrete unequal-effective witness. This is not observed source execution, a deployed environment/transaction, a statement that raw difference is unnecessary, arbitrary normalization/prose proof or patch approval."}}
}

func environmentNormalizationFailures216(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	out := []RepairFieldFailure{}
	for _, w := range environmentNormalizationWitnesses216(s, f, basis) {
		out = append(out, RepairFieldFailure{Field: w.Field, Check: w.Check, Text: w.Text})
	}
	return out
}
