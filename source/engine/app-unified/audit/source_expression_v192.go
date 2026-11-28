package audit

import (
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Parse a bounded Go string-expression prefix out of prose without executing it.
// The closed source language is identifiers, literals, parentheses and +. A call
// or unsupported operation is not approved by recognizing its shorter prefix.
type sourceExpressionPrefix192 struct {
	scan                        scanner.Scanner
	file                        *token.File
	tok                         token.Token
	lit                         string
	start, end, consumed, count int
}

func (p *sourceExpressionPrefix192) next() {
	pos, tok, lit := p.scan.Scan()
	p.tok, p.lit = tok, lit
	p.start = p.file.Offset(pos)
	p.end = p.start + len(lit)
	if lit == "" {
		p.end = p.start + len(tok.String())
	}
	p.count++
}
func (p *sourceExpressionPrefix192) term(depth int) bool {
	if depth > 8 || p.count > 64 {
		return false
	}
	switch p.tok {
	case token.IDENT, token.STRING:
		p.consumed = p.end
		p.next()
		return true
	case token.LPAREN:
		p.next()
		if !p.expr(depth+1) || p.tok != token.RPAREN {
			return false
		}
		p.consumed = p.end
		p.next()
		return true
	}
	return false
}
func (p *sourceExpressionPrefix192) expr(depth int) bool {
	if !p.term(depth) {
		return false
	}
	for p.tok == token.ADD {
		p.next()
		if !p.term(depth + 1) {
			return false
		}
	}
	return p.count <= 64
}
func parseSourceExpressionPrefix192(text string) (ast.Expr, int, bool) {
	if len(text) > 1200 {
		text = text[:1200]
	}
	fs := token.NewFileSet()
	file := fs.AddFile("prose-expression", -1, len(text))
	p := sourceExpressionPrefix192{file: file}
	p.scan.Init(file, []byte(text), func(token.Position, string) {}, 0)
	p.next()
	if !p.expr(0) || p.consumed <= 0 || p.consumed > len(text) {
		return nil, 0, false
	}
	// These are continuations of a Go expression, not prose punctuation.
	switch p.tok {
	case token.LPAREN, token.LBRACK, token.PERIOD, token.SUB, token.MUL, token.QUO:
		return nil, 0, false
	}
	e, err := parser.ParseExpr(text[:p.consumed])
	if err != nil {
		return nil, 0, false
	}
	if _, ok := canonicalStringExpression192(e); !ok {
		return nil, 0, false
	}
	return e, p.consumed, true
}

// Concatenation is associative for this side-effect-free string language.
// Literal quoting/escapes normalize by Go parsing; identifiers remain distinct.
func canonicalStringExpression192(e ast.Expr) ([]string, bool) {
	switch x := e.(type) {
	case *ast.Ident:
		return []string{"identifier:" + x.Name}, true
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return nil, false
		}
		v, err := strconv.Unquote(x.Value)
		return []string{"string:" + v}, err == nil
	case *ast.ParenExpr:
		return canonicalStringExpression192(x.X)
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return nil, false
		}
		a, ok := canonicalStringExpression192(x.X)
		b, yes := canonicalStringExpression192(x.Y)
		if !ok || !yes || len(a)+len(b) > 64 {
			return nil, false
		}
		return append(a, b...), true
	}
	return nil, false
}

func expressionJoinedWithProse192(text string, start int, actual, proposed []string) bool {
	// Unfenced raw再读取 is ambiguous prose, not a proved new Go identifier.
	// A code-fenced expression keeps its literal identifier spelling check.
	if strings.Count(text[:start], "`")%2 == 1 {
		return false
	}
	for _, next := range proposed {
		if !strings.HasPrefix(next, "identifier:") {
			continue
		}
		name := strings.TrimPrefix(next, "identifier:")
		for _, old := range actual {
			if !strings.HasPrefix(old, "identifier:") {
				continue
			}
			prior := strings.TrimPrefix(old, "identifier:")
			if len(name) <= len(prior) || !strings.HasPrefix(name, prior) {
				continue
			}
			r, _ := utf8.DecodeRuneInString(name[len(prior):])
			if r > 127 && unicode.IsLetter(r) {
				return true
			}
		}
	}
	return false
}
