package audit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strings"
	"unicode/utf8"
)

type SourceImplementationGap222 struct {
	Function       string   `json:"function"`
	Evidence       Evidence `json:"name_evidence"`
	DeclarationSHA string   `json:"declaration_sha256"`
}
type SourceImplementationGaps222 struct {
	Policy       string                       `json:"policy"`
	SourceDigest string                       `json:"source_digest"`
	Total        int                          `json:"declarations_without_implementation"`
	Examples     []SourceImplementationGap222 `json:"examples"`
	Scope        string                       `json:"scope"`
}

func sourceImplementationGaps222(s Snapshot) *SourceImplementationGaps222 {
	result := &SourceImplementationGaps222{Policy: "source-implementation-availability/1.0", SourceDigest: s.Digest, Scope: "Supplied Go function declarations without bodies have unavailable implementation. Up to64 name references retained; total counts all declarations. Static findings in available bodies remain candidates. No model request, source execution, missing-body semantics, safety or complete-audit approval."}
	for _, f := range s.Manifest.Files {
		if !strings.HasSuffix(f.Path, ".go") {
			continue
		}
		fs := token.NewFileSet()
		tree, e := parser.ParseFile(fs, f.Path, f.Data, 0)
		if e != nil {
			continue
		}
		u := &factUnit{f, tree, fs, factImports(tree)}
		for _, d := range tree.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body != nil {
				continue
			}
			result.Total++
			if len(result.Examples) >= 64 {
				continue
			}
			ev := u.evidence(fn.Name)
			name := fn.Name.Name
			if len(ev.Quote) > 1024 {
				end := 1024
				for !utf8.ValidString(ev.Quote[:end]) {
					end--
				}
				ev.Quote = ev.Quote[:end]
				ev.End = ev.Start + end
				name = ev.Quote + "…"
			}
			result.Examples = append(result.Examples, SourceImplementationGap222{Function: name, Evidence: ev, DeclarationSHA: Hash([]byte(u.evidence(fn).Quote))})
		}
	}
	if result.Total == 0 {
		return nil
	}
	return result
}
func incompleteSourceMessage222(g *SourceImplementationGaps222) string {
	return fmt.Sprintf("源码有%d个函数声明未提供实现；保留可见代码的静态发现，任务保持待复核。补齐实现后可重新审计。", g.Total)
}

type AssumedSDKScenario222 struct {
	ID              string   `json:"scenario_id"`
	Policy          string   `json:"policy"`
	SourceDigest    string   `json:"source_digest"`
	SDKInterfaceSHA string   `json:"sdk_reference_sha256"`
	SDKStatus       string   `json:"sdk_reference_status"`
	Method          string   `json:"sdk_method"`
	Call            Evidence `json:"source_call"`
	Field           string   `json:"field"`
	Start           int      `json:"start_byte"`
	End             int      `json:"end_byte"`
	Quote           string   `json:"quote"`
	Outcome         string   `json:"assumed_outcome"`
	Assumed         bool     `json:"assumed"`
	Observed        bool     `json:"observed"`
	Scope           string   `json:"scope"`
}

func assumedSDKScenario222(s Snapshot, f Finding) *AssumedSDKScenario222 {
	if !s.sdkPaths222 || !strings.Contains(f.Preconditions, "先应用写入") {
		return nil
	}
	d := sourceSDKDependency216(s, f)
	if d == nil {
		return nil
	}
	text, ok := normalizedSDKPathProse222(f.Preconditions, *d)
	if !ok {
		return nil
	}
	expression := regexp.MustCompile(`(?:^|[。；;\n])[ \t]*((?:假设|若)[ \t]*` + regexp.QuoteMeta(d.SDKMethod) + `[ \t]*先应用写入[ \t]*[，,]?[ \t]*再返回[ \t]*非[ \t]*nil[ \t]*(?:错误|error))(?:[。；;\n]|$)`)
	m := expression.FindStringSubmatchIndex(text)
	if m == nil {
		return nil
	}
	v := &AssumedSDKScenario222{Policy: "source-explicit-sdk-outcome/1.0", SourceDigest: s.Digest, SDKInterfaceSHA: d.SDKInterfaceSHA, SDKStatus: d.SDKStatus, Method: d.SDKMethod, Call: d.WriteEvidence, Field: "preconditions", Start: m[2], End: m[3], Quote: f.Preconditions[m[2]:m[3]], Outcome: "APPLIED_THEN_NON_NIL_ERROR", Assumed: true, Observed: false, Scope: "Explicit model-supplied hypothetical outcome tied to this source SDK call, not an observed SDK/chain fact. Application comes from the explicit assumption, not from non-nil error. The shown error guard cannot reach its Success on this outcome; no commit/rollback or whole-prose/advice proof."}
	v.ID = "sa_" + Hash(JSON(v))[:32]
	return v
}

var successAssertion222 = regexp.MustCompile(`(?:返回|到达|进入|return)[ \t]*(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:Success(?:\(\))?|成功响应|成功返回)`)
var directSuccessDenial222 = regexp.MustCompile(`(?:不|未|没有|不会|不能|不应)[ \t]*$`)
var successDenialPrefix222 = regexp.MustCompile(`(?:(?:并非|不是|不能说|不能认为|不要)[ \t]*)+(?:函数|该函数|此函数|代码|该路径|这一路径|它|本次调用)?[ \t]*$`)
var successDenialWord222 = regexp.MustCompile(`并非|不是|不能说|不能认为|不要`)

func successDenialNegated222(prefix string) bool {
	prefix = afterBoundary215(prefix, "。；;\n，,")
	if loc := successDenialPrefix222.FindStringIndex(prefix); loc != nil {
		return len(successDenialWord222.FindAllStringIndex(prefix[loc[0]:], -1))%2 == 1
	}
	return criticismNegated215(prefix)
}

func sourceClaimsSuccess222(text string) bool {
	for _, loc := range successAssertion222.FindAllStringIndex(text, 32) {
		if critic, denied := quotedCriticismScope207(text, loc[0], loc[1]); critic {
			if denied {
				return true
			}
			continue
		}
		prefix := text[:loc[0]]
		if runtimeLogData214.MatchString(strings.ReplaceAll(prefix, `\"`, `"`)) {
			continue
		}
		if p := directSuccessDenial222.FindStringIndex(prefix); p != nil {
			if !successDenialNegated222(prefix[:p[0]]) {
				continue
			}
			return true
		}
		if negatedEventClause189(text, loc[0], loc[1]) {
			continue
		}
		return true
	}
	return false
}
func assumedSDKScenarioFailures222(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	scenario := assumedSDKScenario222(s, f)
	if scenario == nil {
		return nil
	}
	d := sourceSDKDependency216(s, f)
	if d == nil {
		return nil
	}
	if positive, _ := sourceSDKSuccessSpecified216(f.Preconditions, *d); positive {
		return []RepairFieldFailure{{"preconditions", "SOURCE_SDK_OUTCOME_ASSUMPTIONS_UNRESOLVED", f.Preconditions}}
	}
	out := []RepairFieldFailure{}
	for _, v := range []struct{ name, text string }{{"reason", f.Reason}, {"basis", basis}} {
		if sourceClaimsSuccess222(v.text) {
			out = append(out, RepairFieldFailure{v.name, "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_DENIED", v.text})
		}
	}
	return out
}
