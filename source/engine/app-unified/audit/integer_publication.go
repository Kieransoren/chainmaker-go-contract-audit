package audit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
)

type integerFields struct {
	Reason        string `json:"reason"`
	Preconditions string `json:"preconditions"`
	Suggestion    string `json:"suggestion"`
}

type integerOrderPublication struct {
	Actor        string        `json:"actor"`
	SourceDigest string        `json:"source_digest"`
	Parser       string        `json:"parser"`
	Parse        Evidence      `json:"parse"`
	Decrement    Evidence      `json:"decrement"`
	Proposed     integerFields `json:"model_fields"`
	Published    integerFields `json:"source_bound_fields"`
}

func fieldsOfInteger(f Finding) integerFields {
	return integerFields{f.Reason, f.Preconditions, f.Suggestion}
}

func sourceDecrement(s Snapshot, f Finding) (Evidence, bool) {
	if ValidateEvidence(s, f.Evidence) != nil {
		return Evidence{}, false
	}
	for _, file := range s.Manifest.Files {
		if file.Path != f.Evidence.File {
			continue
		}
		set := token.NewFileSet()
		tree, err := parser.ParseFile(set, file.Path, file.Data, 0)
		if err != nil {
			return Evidence{}, false
		}
		imports := map[string]string{}
		for _, spec := range tree.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil || path != "strconv" {
				continue
			}
			name := "strconv"
			if spec.Name != nil {
				name = spec.Name.Name
			}
			imports[name] = path
		}
		var evidence Evidence
		for _, decl := range tree.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name.Name != f.Function {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				b, ok := n.(*ast.BlockStmt)
				if !ok {
					return true
				}
				for i, stmt := range b.List {
					if i+1 == len(b.List) || set.PositionFor(stmt.Pos(), false).Offset != f.Evidence.Start || set.PositionFor(stmt.End(), false).Offset != f.Evidence.End {
						continue
					}
					a, ok := stmt.(*ast.AssignStmt)
					if !ok || len(a.Lhs) != 2 || len(a.Rhs) != 1 {
						continue
					}
					result, rOK := a.Lhs[0].(*ast.Ident)
					ignored, iOK := a.Lhs[1].(*ast.Ident)
					call, cOK := a.Rhs[0].(*ast.CallExpr)
					next, nOK := b.List[i+1].(*ast.IncDecStmt)
					if !rOK || result.Obj == nil || !iOK || ignored.Name != "_" || !cOK || !nOK || next.Tok != token.DEC {
						continue
					}
					if call.Ellipsis.IsValid() || (f.Fact == "strconv.Atoi" && len(call.Args) != 1) || (f.Fact != "strconv.Atoi" && len(call.Args) != 3) {
						continue
					}
					id, ok := next.X.(*ast.Ident)
					if !ok || id.Obj != result.Obj {
						continue
					}
					member, ok := call.Fun.(*ast.SelectorExpr)
					if !ok {
						continue
					}
					pkg, ok := member.X.(*ast.Ident)
					if !ok || pkg.Obj != nil || imports[pkg.Name] != "strconv" || "strconv."+member.Sel.Name != f.Fact {
						continue
					}
					start, end := set.PositionFor(next.Pos(), false), set.PositionFor(next.End(), false)
					evidence = Evidence{file.Path, start.Offset, end.Offset, start.Line, end.Line, string(file.Data[start.Offset:end.Offset])}
				}
				return true
			})
		}
		return evidence, evidence.Quote != "" && ValidateEvidence(s, evidence) == nil
	}
	return Evidence{}, false
}

func integerOrderForPublication(s Snapshot, c CandidateRecord) *integerOrderPublication {
	f := c.Original
	if s.Digest == "" || !typedIntegerFinding(f) || f.Reason != integerDecrementReason || f.Preconditions != integerDecrementPremise || f.Suggestion != integerDecrementFix ||
		f.ID != FindingID(f) || c.Disposition != "revise" || len(c.Checks) != 0 || c.Proposal == nil || c.Proposal.ID != c.ID || c.Proposal.Disposition != "revise" || c.Proposal.Patch == nil {
		return nil
	}
	if c.SourceFields242 != nil || c.NativeReportBinding != nil || c.PreconditionBinding != nil || c.SDKPreconditionBinding != nil || c.SuccessConditions240 != nil || c.EnvironmentConditions241 != nil {
		return nil
	}
	if c.Draft.ID != f.ID || c.Draft.Evidence != f.Evidence {
		return nil
	}
	proposed := fieldsOfInteger(patchFinding(c.Draft, c.Proposal.Patch))
	published := fieldsOfInteger(f)
	if proposed == published {
		return nil
	}
	next, ok := sourceDecrement(s, f)
	if !ok {
		return nil
	}
	return &integerOrderPublication{"HOST_SOURCE_VERIFIER", s.Digest, f.Fact, f.Evidence, next, proposed, published}
}

// Reconstruct the binding from the stored source and proposal during ordinary report reads.
func validateIntegerOrderPublications(s Snapshot, r Report) error {
	if r.Quality == nil {
		return nil
	}
	found := make(map[string]Finding, len(r.Findings))
	for _, f := range r.Findings {
		found[f.ID] = f
	}
	for _, c := range r.Quality.Candidates {
		var expected *integerOrderPublication
		if usesRulesR60(r.RulesetVersion) {
			expected = integerOrderForPublication(s, c)
		}
		if expected == nil {
			if c.IntegerOrder != nil {
				return fmt.Errorf("UNSUPPORTED_INTEGER_ORDER_PUBLICATION")
			}
			continue
		}
		actual, ok := found[c.Original.ID]
		if c.IntegerOrder == nil || *c.IntegerOrder != *expected || !ok || actual.Evidence != expected.Parse || fieldsOfInteger(actual) != expected.Published {
			return fmt.Errorf("INTEGER_ORDER_PUBLICATION_MISMATCH")
		}
	}
	return nil
}
