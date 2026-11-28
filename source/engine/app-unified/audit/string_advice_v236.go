package audit

import (
	"context"
	"encoding/json"
	"go/ast"
	"regexp"
	"sort"
	"strings"

	"github.com/cloudwego/eino/components/tool/stringproof"
)

type StringAdviceWitness236 struct {
	Actor        string               `json:"actor"`
	Policy       string               `json:"policy"`
	SourceDigest string               `json:"source_digest"`
	PolicySHA    string               `json:"business_policy_digest"`
	Field        string               `json:"field"`
	TextSHA      string               `json:"text_sha256"`
	Start        int                  `json:"start_byte"`
	End          int                  `json:"end_byte"`
	Quote        string               `json:"quote"`
	Binding      *stringproof.Binding `json:"source_parameter_binding,omitempty"`
	Expression   string               `json:"expression,omitempty"`
	Proof        stringproof.Result   `json:"expression_proof"`
	Check        string               `json:"check,omitempty"`
	Scope        string               `json:"scope"`
}

type stringAdviceRequest236 struct {
	digest string
	ctx    context.Context
}

var normalizationWord236 = regexp.MustCompile(`(?i)规范化|归一化|标准化|normaliz(?:ation|e|ing|ed)`)
var normalizationExplicit236 = regexp.MustCompile("^(?:的)?[ \\t]*(?:表达式|expression)[ \\t]*(?:为|是|=|:|：)[ \\t]*`([^`\\r\\n]{1,1000})`")
var normalizationOperator236 = regexp.MustCompile(`strings\.(?:TrimSpace|ToLower|ToUpper)\([A-Za-z0-9_ ."\\+()\t]{1,256}\)`)
var separateNormalizationDesign236 = regexp.MustCompile(`(?i)(?:需要?|必须|须)[ \t]*(?:另行|单独)(?:业务)?(?:审批|批准)|(?:属于|作为)[ \t]*重新设计|requires?[ \t]+separate business approval`)
var negatedNormalizationDesign236 = regexp.MustCompile(`(?i)(?:不|无|非|不是|并非|not|without)[ \t]*$`)
var directNormalizationBan236 = regexp.MustCompile(`(?:不|禁止|避免|无需|无须)[ \t]*$`)
var negatedNormalizationBan236 = regexp.MustCompile(`(?:不是|并非|不能说|不要认为|不应认为)[ \t]*$`)
var normalizationProposal236 = regexp.MustCompile(`(?i)修复|建议|改为|替换|修改为|repair|recommend`)

type normalizationOccurrence236 struct {
	start, end int
	expression string
}

func normalizationOccurrences236(text string) []normalizationOccurrence236 {
	out := []normalizationOccurrence236{}
	for _, loc := range normalizationWord236.FindAllStringIndex(text, 16) {
		v := normalizationOccurrence236{start: loc[0], end: loc[1]}
		if exact := normalizationExplicit236.FindStringSubmatchIndex(text[loc[1]:]); exact != nil {
			v.expression = text[loc[1]+exact[2] : loc[1]+exact[3]]
			v.end = loc[1] + exact[1]
		}
		out = append(out, v)
	}
	for _, loc := range normalizationOperator236.FindAllStringIndex(text, 16) {
		overlap := false
		for _, v := range out {
			if v.start <= loc[0] && loc[1] <= v.end {
				overlap = true
			}
		}
		if !overlap {
			out = append(out, normalizationOccurrence236{start: loc[0], end: loc[1], expression: text[loc[0]:loc[1]]})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].start < out[j].start })
	return out
}

func normalizationAsserted236(text string, start, end int) bool {
	if !sourceConditionOccurrence218(text, start, end) || negativeCodeExample190(text, start, end) {
		return false
	}
	before := afterBoundary215(text[:start], "。；;\n")
	if ban := directNormalizationBan236.FindStringIndex(before); ban != nil && !negatedNormalizationBan236.MatchString(before[:ban[0]]) {
		return false
	}
	after := text[end:]
	if cut := strings.IndexAny(after, "。；;\n"); cut >= 0 {
		after = after[:cut]
	}
	clause := before + text[start:end] + after
	for _, loc := range separateNormalizationDesign236.FindAllStringIndex(clause, 8) {
		if !negatedNormalizationDesign236.MatchString(clause[:loc[0]]) {
			return false
		}
	}
	return true
}

// This is an advice-completeness/identity check, not a claim that arbitrary
// comments/policy forbid all transformations or that a witness input is admitted.
func stringAdviceWitnesses236(s Snapshot, f Finding, basis ...string) []StringAdviceWitness236 {
	out := stringAdviceForText236(s, f, "suggestion")
	if len(basis) == 1 && basis[0] != "" {
		other := f
		other.Suggestion = basis[0]
		out = append(out, stringAdviceForText236(s, other, "basis")...)
	}
	return out
}

func stringAdviceForText236(s Snapshot, f Finding, field string) []StringAdviceWitness236 {
	if !s.stringAdvice236 || (f.Category != "CM-G02" && f.Category != "CM-G03") || len(f.Suggestion) > 8192 {
		return nil
	}
	locations := normalizationOccurrences236(f.Suggestion)
	if len(locations) == 0 {
		return nil
	}
	_, owner, ok := semanticOwner218(s, f)
	if !ok || owner.decl.Type.Params == nil {
		return nil
	}
	parameter := ""
	count := 0
	for _, field := range owner.decl.Type.Params.List {
		for _, id := range field.Names {
			count++
			typ, ok := field.Type.(*ast.Ident)
			if ok && typ.Name == "string" && typ.Obj == nil {
				parameter = id.Name
			}
		}
	}
	if count != 1 || parameter == "" {
		return nil
	}
	stableParameter := true
	ast.Inspect(owner.decl.Body, func(node ast.Node) bool {
		switch v := node.(type) {
		case *ast.AssignStmt:
			for _, lhs := range v.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name == parameter {
					stableParameter = false
				}
			}
		case *ast.ValueSpec:
			for _, id := range v.Names {
				if id.Name == parameter {
					stableParameter = false
				}
			}
		case *ast.UnaryExpr:
			if id, ok := v.X.(*ast.Ident); ok && id.Name == parameter && v.Op.String() == "&" {
				stableParameter = false
			}
		}
		return true
	})
	bound, bindErr := stringproof.NewBoundTool(owner.unit.file.Data, owner.decl.Name.Name, parameter)
	requestContext := context.Background()
	contextBound := true
	if scope := s.stringAdviceRequest236; scope != nil {
		if scope.digest != s.Digest || scope.ctx == nil {
			contextBound = false
		} else {
			requestContext = scope.ctx
		}
	}
	out := []StringAdviceWitness236{}
	for _, v := range locations {
		if field == "basis" && !normalizationProposal236.MatchString(afterBoundary215(f.Suggestion[:v.start], "。；;\n")) {
			continue
		}
		if !normalizationAsserted236(f.Suggestion, v.start, v.end) {
			continue
		}
		w := StringAdviceWitness236{Actor: "HOST_READONLY_EINO_STRING_TOOL", Policy: stringproof.Policy, SourceDigest: s.Digest, PolicySHA: Hash(JSON(s.Policy)), Field: field, TextSHA: Hash([]byte(f.Suggestion)), Start: v.start, End: v.end, Quote: f.Suggestion[v.start:v.end], Expression: v.expression, Proof: stringproof.Result{Status: "UNRESOLVED", Scope: stringproof.Scope}, Scope: "Finite asserted-advice span bound to actual source parameter and all snapshot/policy bytes. Unspecified expression needs clarification. Nonidentity is mathematical counterevidence, not proof of a business-policy violation or that its input reaches SDK/Success. Source annotation authority and proposed import/type resolution are unverified; explicit separately approved redesigns are outside current repair. No code/SDK/patch execution or whole-prose approval."}
		if bindErr != nil {
			w.Proof.Reason = bindErr.Error()
			w.Check = "ADVICE_STRING_TRANSFORMATION_UNRESOLVED"
		} else {
			binding := bound.Binding()
			w.Binding = &binding
			if !contextBound {
				w.Proof.Reason = "SOURCE_ADVICE_REQUEST_CONTEXT_NOT_BOUND"
				w.Check = "ADVICE_STRING_TRANSFORMATION_UNRESOLVED"
			} else if requestContext.Err() != nil {
				w.Proof.Reason = requestContext.Err().Error()
				w.Check = "ADVICE_STRING_TRANSFORMATION_UNRESOLVED"
			} else if !stableParameter {
				w.Proof.Reason = "SOURCE_PARAMETER_REASSIGNMENT_SHADOWING_OR_ADDRESS_ESCAPE"
				w.Check = "ADVICE_STRING_TRANSFORMATION_UNRESOLVED"
			} else if v.expression == "" {
				w.Proof.Reason = "NO_EXPLICIT_ALTERNATIVE_EXPRESSION"
				w.Check = "ADVICE_STRING_TRANSFORMATION_UNSPECIFIED"
			} else {
				raw, err := bound.InvokableRun(requestContext, string(JSON(stringproof.Proposal{BindingID: binding.ID, Expression: v.expression})))
				var result stringproof.Output
				if err != nil {
					w.Proof.Reason = err.Error()
					w.Check = "ADVICE_STRING_TRANSFORMATION_UNRESOLVED"
				} else if json.Unmarshal([]byte(raw), &result) != nil || result.Binding != binding || result.Expression != v.expression {
					w.Proof.Reason = "STRING_TOOL_OUTPUT_NOT_BOUND"
					w.Check = "ADVICE_STRING_TRANSFORMATION_UNRESOLVED"
				} else {
					w.Proof = result.Proof
					if w.Proof.Status == "NON_IDENTITY_COUNTEREXAMPLE" {
						w.Check = "ADVICE_STRING_TRANSFORMATION_NOT_IDENTITY"
					} else if w.Proof.Status != "IDENTITY_PROVED" {
						w.Check = "ADVICE_STRING_TRANSFORMATION_UNRESOLVED"
					}
				}
			}
		}
		out = append(out, w)
	}
	return out
}
