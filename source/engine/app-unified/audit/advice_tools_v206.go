package audit

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strings"

	"github.com/cloudwego/eino/components/tool/rangeproof"
)

type rangeToolEntry206 struct {
	fact NumericTrace
	tool *rangeproof.BoundTool
	err  string
}
type rangeToolIndex206 struct {
	digest, policySHA string
	ctx               context.Context
	entries           []rangeToolEntry206
}

func packageIntegerShadow206(s Snapshot) bool {
	names := map[string]bool{"int8": true, "int16": true, "int32": true, "int64": true}
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		tree, err := parser.ParseFile(token.NewFileSet(), file.Path, file.Data, 0)
		if err != nil {
			return true
		}
		for _, d := range tree.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && names[fn.Name.Name] {
				return true
			}
			if decl, ok := d.(*ast.GenDecl); ok {
				for _, spec := range decl.Specs {
					switch v := spec.(type) {
					case *ast.TypeSpec:
						if names[v.Name.Name] {
							return true
						}
					case *ast.ValueSpec:
						for _, id := range v.Names {
							if names[id.Name] {
								return true
							}
						}
					}
				}
			}
		}
	}
	return false
}

type RangeAdviceWitness206 struct {
	Actor          string            `json:"actor"`
	Policy         string            `json:"policy"`
	SourceDigest   string            `json:"source_digest"`
	PolicySHA      string            `json:"source_policy_sha256"`
	FactID         string            `json:"source_fact_id"`
	FactSHA        string            `json:"source_fact_sha256"`
	Evidence       Evidence          `json:"function_evidence"`
	Field          string            `json:"field"`
	Start          int               `json:"claim_start_byte"`
	End            int               `json:"claim_end_byte"`
	Claim          string            `json:"claim"`
	Expression     string            `json:"expression"`
	RejectWhenTrue bool              `json:"reject_when_true"`
	Proof          rangeproof.Result `json:"proof"`
	Error          string            `json:"unresolved_reason,omitempty"`
	Scope          string            `json:"scope"`
}
type NumericSDKEffectWitness206 struct {
	Actor        string                `json:"actor"`
	SourceDigest string                `json:"source_digest"`
	Field        string                `json:"field"`
	Start        int                   `json:"claim_start_byte"`
	End          int                   `json:"claim_end_byte"`
	Claim        string                `json:"claim"`
	Check        string                `json:"check"`
	ErrorPath    WriteErrorForwardFact `json:"checked_sdk_error_path"`
	Required     string                `json:"required_condition"`
	Scope        string                `json:"scope"`
}

func adviceToolsEnabled206(s Snapshot) bool {
	return s.adviceProof206 && !s.legacyHostValidation && !s.legacyDomainReview && !s.legacyReviewBounds
}
func buildRangeTools206(s Snapshot, ctx context.Context) *rangeToolIndex206 {
	if ctx == nil {
		ctx = context.Background()
	}
	index := &rangeToolIndex206{digest: s.Digest, policySHA: Hash(JSON(s.Policy)), ctx: ctx}
	if !adviceToolsEnabled206(s) {
		return index
	}
	facts := factsFor(s).Numeric
	shadowed := false
	if len(facts) > 0 {
		shadowed = packageIntegerShadow206(s)
	}
	for _, fact := range facts {
		if fact.RangeBeforeNarrow || ValidateEvidence(s, fact.Evidence) != nil || fact.ID != factID(s, "numeric", fact.Evidence) {
			continue
		}
		for _, file := range s.Manifest.Files {
			if file.Path != fact.Evidence.File {
				continue
			}
			entry := rangeToolEntry206{fact: fact}
			t, err := rangeproof.NewBoundTool(file.Data, fact.Function, fact.Min, fact.Max)
			if err != nil {
				entry.err = err.Error()
			} else if shadowed {
				entry.err = "SOURCE_PACKAGE_INTEGER_TYPE_SHADOWED"
			} else if t.Binding().SourceSHA256 != file.SHA256 || t.Binding().Spec.Bits != fact.ParseBits || t.Binding().Quote != fact.Evidence.Quote {
				entry.err = "SOURCE_TOOL_BINDING_MISMATCH"
			} else {
				entry.tool = t
			}
			index.entries = append(index.entries, entry)
		}
	}
	return index
}

var rangeAdvicePattern206 = regexp.MustCompile("(?:先判断|先检查|判断)[ \\t]*[`]?([A-Za-z0-9_!<>=&|() \\t+*/.%-]{1,512})[`]?[ \\t]*[，,]?[ \\t]*(不满足则|不满足时|条件不成立时|条件为假时|越界立即|越界即|条件为真时|条件成立时|则)[ \\t]*(?:返回[ \\t]*(?:[A-Za-z_][A-Za-z0-9_]*\\.Error|Error|错误)|拒绝)")

func rangeAdviceWitnesses206(s Snapshot, f Finding, basis string) []RangeAdviceWitness206 {
	if !adviceToolsEnabled206(s) || f.Category != "CM-G05" || len(f.Suggestion) > 8192 {
		return nil
	}
	index := s.rangeTools206
	if index == nil || index.digest != s.Digest || index.policySHA != Hash(JSON(s.Policy)) {
		index = buildRangeTools206(s, context.Background())
	}
	out := []RangeAdviceWitness206{}
	// This recognizer covers explicit replacement instructions, not arbitrary
	// prose. The AST tool itself accepts the broader bounded Boolean language.
	for _, entry := range index.entries {
		if !factOverlaps(f.Evidence, entry.fact.Evidence) {
			continue
		}
		pattern := rangeAdvicePattern206
		if outcomeScopesEnabled207(s) {
			pattern = rangeAdvicePattern207
		}
		for _, loc := range pattern.FindAllStringSubmatchIndex(f.Suggestion, 16) {
			if identityExcluded200(f.Suggestion, loc[0], loc[1]) || excludedOccurrence190(f.Suggestion, loc[0], loc[1]) {
				continue
			}
			expression := strings.TrimSpace(f.Suggestion[loc[2]:loc[3]])
			effect := f.Suggestion[loc[4]:loc[5]]
			reject := !strings.HasPrefix(effect, "不满足") && !strings.Contains(effect, "不成立") && !strings.Contains(effect, "为假")
			w := RangeAdviceWitness206{Actor: "HOST_READONLY_EINO_TOOL", Policy: "source-range-advice/1.0", SourceDigest: s.Digest, PolicySHA: index.policySHA, FactID: entry.fact.ID, FactSHA: Hash(JSON(entry.fact)), Evidence: entry.fact.Evidence, Field: "suggestion", Start: loc[0], End: loc[1], Claim: f.Suggestion[loc[0]:loc[1]], Expression: expression, RejectWhenTrue: reject, Proof: rangeproof.Result{Status: "UNRESOLVED"}, Scope: "Exact source-bound numeric rejection predicate only. The finite prose extractor supplies its explicit true/false rejection direction; other prose remains unproved. No SDK effects, insertion point, execution or complete-patch approval."}
			if entry.tool == nil {
				w.Error = entry.err
			} else {
				raw, err := entry.tool.InvokableRun(index.ctx, string(JSON(rangeproof.Proposal{Expression: expression, RejectWhenTrue: reject})))
				var result rangeproof.ToolOutput
				if err != nil {
					w.Error = err.Error()
				} else if json.Unmarshal([]byte(raw), &result) != nil {
					w.Error = "SOURCE_TOOL_OUTPUT_INVALID"
				} else {
					w.Proof = result.Proof
					w.Error = result.Error
				}
			}
			out = append(out, w)
		}
	}
	return out
}

var numericWriteEffect206 = regexp.MustCompile(`(?:均|都|从而)?被(?:写入|持久化)|随后[^。；;\n]{0,24}(?:写入|持久化)|持久化的是|写入并(?:成功)?返回`)
var numericSDKSuccess206 = regexp.MustCompile(`(?:PutState(?:FromKey)?|SDK(?:读写|写入)|写入)[^。；;\n]{0,28}(?:成功|error\s*==\s*nil)`)
var numericSDKDenial206 = regexp.MustCompile(`(?:不涉及|无需|不需要|无须|不依赖|不要求)[^。；;\n]{0,20}(?:SDK|PutState)[^。；;\n]{0,24}(?:成功|error\s*==\s*nil)`)

func numericSDKEffectWitnesses206(s Snapshot, f Finding, basis string) []NumericSDKEffectWitness206 {
	if !adviceToolsEnabled206(s) || f.Category != "CM-G05" {
		return nil
	}
	// Older validators project basis into an otherwise empty synthetic finding.
	// Check that rationale with the actual candidate's prerequisites below,
	// rather than inventing an absent SDK condition in this contextless view.
	if basis == "" && f.Preconditions == "" && f.Suggestion == "" {
		return nil
	}
	relevant := false
	for _, n := range factsFor(s).Numeric {
		relevant = relevant || factOverlaps(f.Evidence, n.Evidence)
	}
	if !relevant {
		return nil
	}
	forwards := writeErrorForwardFacts(s, f)
	if len(forwards) != 1 {
		return nil
	}
	path := forwards[0]
	if path.SourceDigest != s.Digest || ValidateEvidence(s, path.HelperReturn) != nil || ValidateEvidence(s, path.CallerCheck) != nil {
		return nil
	}
	positive, denied := false, false
	if outcomeScopesEnabled207(s) {
		positive, denied = sdkSuccessScope207(s, f)
	} else {
		for _, loc := range numericSDKDenial206.FindAllStringIndex(f.Preconditions, 16) {
			denied = denied || !excludedOccurrence190(f.Preconditions, loc[0], loc[1])
		}
		for _, loc := range numericSDKSuccess206.FindAllStringIndex(f.Preconditions, 16) {
			prefix := f.Preconditions[:loc[0]]
			negated := strings.HasSuffix(prefix, "不涉及") || strings.HasSuffix(prefix, "无需") || strings.HasSuffix(prefix, "不要求")
			positive = positive || !negated && !excludedOccurrence190(f.Preconditions, loc[0], loc[1])
		}
	}
	if positive && !denied {
		return nil
	}
	out := []NumericSDKEffectWitness206{}
	for _, field := range []struct{ name, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis}} {
		if len(field.text) > 8192 {
			continue
		}
		for _, loc := range numericWriteEffect206.FindAllStringIndex(field.text, 16) {
			if excludedOccurrence190(field.text, loc[0], loc[1]) || quotedNonAdvice193(field.text, loc[0], loc[1]) {
				continue
			}
			check := "NUMERIC_SDK_EFFECT_SUCCESS_PRECONDITION_UNSPECIFIED"
			if denied {
				check = "NUMERIC_SDK_EFFECT_SUCCESS_PRECONDITION_DENIED"
			}
			out = append(out, NumericSDKEffectWitness206{Actor: "HOST_SOURCE_VERIFIER", SourceDigest: s.Digest, Field: field.name, Start: loc[0], End: loc[1], Claim: field.text[loc[0]:loc[1]], Check: check, ErrorPath: path, Required: path.Operation + " returns error == nil before asserting the source Success path", Scope: "The actual caller returns sdk.Error if this helper returns a non-nil SDK error. Passing numeric guards does not guarantee SDK success or a Success response. This is a missing/denied assumption, not proof of no mutation, rollback or ledger commit."})
		}
	}
	return out
}
func adviceToolFieldFailures206(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	out := []RepairFieldFailure{}
	seen := map[string]bool{}
	add := func(field, code, text string) {
		if !seen[field+code] {
			seen[field+code] = true
			out = append(out, RepairFieldFailure{field, code, text})
		}
	}
	for _, w := range rangeAdviceWitnesses206(s, f, basis) {
		if w.Proof.Status == "COUNTEREXAMPLE" {
			add("suggestion", "NUMERIC_ADVICE_REJECT_PREDICATE_COUNTEREXAMPLE", f.Suggestion)
		} else if w.Proof.Status != "EQUIVALENT_IN_BOUND_DOMAIN" || w.Error != "" {
			add("suggestion", "NUMERIC_ADVICE_REJECT_PREDICATE_UNRESOLVED", f.Suggestion)
		}
	}
	for _, w := range numericSDKEffectWitnesses206(s, f, basis) {
		add("preconditions", w.Check, f.Preconditions)
	}
	return out
}
