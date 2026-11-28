package audit

import (
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"regexp"
	"sort"
	"strings"
)

const nestedWrapperArityCode = "BUSINESS_NESTED_WRAPPER_CALL_ARITY_MISMATCH"
const nestedAmbiguousRolesCode = "BUSINESS_NESTED_SDK_ROLES_UNSPECIFIED"

type proseWrapperSignature struct {
	name     string
	arity    int
	evidence Evidence
}
type proseWrapperMismatch struct {
	start, end int
	evidence   Evidence
}

// Only declarations in the regenerated, source-bound SDK call chain qualify.
// A same-named unrelated function or a model-proposed signature is not a fact.
func boundProseWrappers(s Snapshot, p *ReplayDelegationProof) []proseWrapperSignature {
	byName := map[string]proseWrapperSignature{}
	ambiguous := map[string]bool{}
	for _, op := range p.Operations {
		for _, ev := range op.Evidence {
			if ValidateEvidence(s, ev) != nil {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), "bound.go", "package bound\n"+ev.Quote, 0)
			if err != nil || len(file.Decls) != 1 {
				continue
			}
			decl, ok := file.Decls[0].(*ast.FuncDecl)
			if !ok || decl.Recv != nil {
				continue
			}
			n := 0
			variadic := false
			for _, field := range decl.Type.Params.List {
				if _, yes := field.Type.(*ast.Ellipsis); yes {
					variadic = true
				}
				if len(field.Names) == 0 {
					n++
				} else {
					n += len(field.Names)
				}
			}
			if variadic {
				continue
			}
			sig := proseWrapperSignature{decl.Name.Name, n, ev}
			if old, exists := byName[sig.name]; exists && old.evidence != ev {
				ambiguous[sig.name] = true
			}
			byName[sig.name] = sig
		}
	}
	var out []proseWrapperSignature
	for name, sig := range byName {
		if !ambiguous[name] {
			out = append(out, sig)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

var prosePseudocode = regexp.MustCompile(`(?i)(?:伪代码|示意调用|pseudocode)[ \t：:]*$`)

func wrapperArityMismatches(text string, wrappers []proseWrapperSignature) []proseWrapperMismatch {
	var out []proseWrapperMismatch
	if len(text) > 7200 {
		return out
	}
	for _, sig := range wrappers {
		pattern := regexp.MustCompile(`\b` + regexp.QuoteMeta(sig.name) + `[ \t]*\(`)
		for _, loc := range pattern.FindAllStringIndex(text, -1) {
			if loc[0] > 0 && text[loc[0]-1] == '.' {
				continue
			}
			prefix := afterBoundary215(text[:loc[0]], "。；;\n，,")
			if denial := laterReadDenialPrefix.FindStringIndex(prefix); denial != nil && !criticismNegated215(prefix[:denial[0]]) {
				continue
			}
			if prosePseudocode.MatchString(strings.TrimRight(prefix, " \t\x60")) {
				continue
			}
			fs := token.NewFileSet()
			f := fs.AddFile("prose.go", -1, len(text)-loc[0])
			var scan scanner.Scanner
			scan.Init(f, []byte(text[loc[0]:]), func(token.Position, string) {}, 0)
			depth, end := 0, -1
			for {
				pos, tok, _ := scan.Scan()
				if tok == token.EOF {
					break
				}
				if tok == token.LPAREN {
					depth++
				}
				if tok == token.RPAREN {
					depth--
					if depth == 0 {
						end = loc[0] + f.Offset(pos) + 1
						break
					}
				}
			}
			if end < 0 {
				continue
			}
			expr, err := parser.ParseExpr(text[loc[0]:end])
			if err != nil {
				continue
			}
			call, ok := expr.(*ast.CallExpr)
			if !ok || call.Ellipsis.IsValid() {
				continue
			}
			if len(call.Args) != sig.arity && assertedNestedProseSpan(text, loc[0], end) {
				out = append(out, proseWrapperMismatch{loc[0], end, sig.evidence})
			}
		}
	}
	return out
}

// Three SDK roles cannot be identified by a two-role "key/value" label.
// Unlabelled wrapper argument lists retain their own valid parameter order.
var ambiguousSDKRoles = regexp.MustCompile(`(?:状态)?键[ \t]*/[ \t]*值[ \t]*[（(][ \t]*([^/。；;\n（）()]{1,64})[ \t]*/[ \t]*([^/。；;\n（）()]{1,64})[ \t]*/[ \t]*([^/。；;\n（）()，,]{1,64})`)
var namespaceRolePrefix = regexp.MustCompile(`命名空间[ \t]*/[ \t]*$`)

func ambiguousSDKRoleSpans(text string, p *ReplayDelegationProof, op NestedSDKOperation) [][2]int {
	if op.Method != "PutState" || len(op.Arguments) != 3 || len(text) > 7200 {
		return nil
	}
	var out [][2]int
	for _, loc := range ambiguousSDKRoles.FindAllStringSubmatchIndex(text, -1) {
		prefix := strings.TrimRight(text[:loc[0]], " \t")
		if namespaceRolePrefix.MatchString(prefix) {
			continue
		}
		values := []string{text[loc[2]:loc[3]], text[loc[4]:loc[5]], text[loc[6]:loc[7]]}
		if nestedSDKArgumentMatches(p, op.Arguments[0], values[0]) &&
			((nestedSDKArgumentMatches(p, op.Arguments[1], values[1]) && nestedSDKArgumentMatches(p, op.Arguments[2], values[2])) ||
				(nestedSDKArgumentMatches(p, op.Arguments[2], values[1]) && nestedSDKArgumentMatches(p, op.Arguments[1], values[2]))) {
			out = append(out, [2]int{loc[0], loc[1]})
		}
	}
	return out
}
