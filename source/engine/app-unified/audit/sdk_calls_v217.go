package audit

import (
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"regexp"
)

const SourceDependencyPolicy217 = "conditional-source-sdk-dependency/1.1"

var proseCallStart217 = regexp.MustCompile(`(?:[A-Za-z_][A-Za-z0-9_]*[ \t]*\.[ \t]*)*[A-Za-z_][A-Za-z0-9_]*[ \t]*\(`)
var sdkMethodWord217 = regexp.MustCompile(`\bPutState\b`)

func asciiIdentifierByte217(v byte) bool {
	return v == '_' || v >= 'a' && v <= 'z' || v >= 'A' && v <= 'Z' || v >= '0' && v <= '9'
}

// Parse only a bounded expression ending at the matching outer parenthesis.
// Strings/comments are tokenized, so a fake nil outcome in an argument is data.
func proseCallEnd217(text string, start int) (int, bool) {
	end := len(text)
	if end-start > 1024 {
		end = start + 1024
	}
	raw := []byte(text[start:end])
	fs := token.NewFileSet()
	file := fs.AddFile("prose-call", -1, len(raw))
	var scan scanner.Scanner
	errors := 0
	scan.Init(file, raw, func(token.Position, string) { errors++ }, 0)
	depth := 0
	seen := false
	for budget := 0; budget < 128; budget++ {
		pos, tok, _ := scan.Scan()
		if errors > 0 || tok == token.EOF {
			return 0, false
		}
		if tok == token.LPAREN {
			depth++
			seen = true
		}
		if tok == token.RPAREN {
			depth--
			if depth < 0 {
				return 0, false
			}
			if seen && depth == 0 {
				return start + file.Offset(pos) + 1, true
			}
		}
	}
	return 0, false
}
func unparen217(e ast.Expr) ast.Expr {
	for i := 0; i < 16; i++ {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
	return nil
}
func sourceWriteCallee217(e ast.Expr, d SourceSDKDependency216) bool {
	e = unparen217(e)
	if id, ok := e.(*ast.Ident); ok {
		return id.Name == d.SDKMethod
	}
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != d.SDKMethod {
		return false
	}
	instance, ok := sel.X.(*ast.SelectorExpr)
	if !ok || instance.Sel.Name != "Instance" {
		return false
	}
	pkg, ok := instance.X.(*ast.Ident)
	if !ok {
		return false
	}
	for _, name := range d.SDKAliases {
		if pkg.Name == name {
			return true
		}
	}
	return false
}
func sourceWriteCall217(text string, d SourceSDKDependency216) bool {
	e, err := parser.ParseExpr(text)
	if err != nil {
		return false
	}
	call, ok := e.(*ast.CallExpr)
	if !ok || call.Ellipsis.IsValid() || !sourceWriteCallee217(call.Fun, d) {
		return false
	}
	// Empty parentheses retain216's conventional bare-method mention. A fully
	// specified call must match every source argument, never just its method.
	if len(call.Args) == 0 {
		return true
	}
	expr, err := parser.ParseExpr(d.WriteEvidence.Quote)
	if err != nil {
		return false
	}
	expected, ok := expr.(*ast.CallExpr)
	if !ok || len(expected.Args) != 3 || len(call.Args) != 3 {
		return false
	}
	for i := 0; i < 2; i++ {
		a, ok := literalString(unparen217(call.Args[i]))
		b, bok := literalString(unparen217(expected.Args[i]))
		if !ok || !bok || a != b {
			return false
		}
	}
	a, ok := unparen217(call.Args[2]).(*ast.Ident)
	b, bok := unparen217(expected.Args[2]).(*ast.Ident)
	return ok && bok && a.Name == b.Name
}
func maskProse217(dst []byte, start, end int, term string) {
	for i := start; i < end; i++ {
		dst[i] = ' '
	}
	copy(dst[start:end], term)
}
func normalizeSDKMentions217(text string, d SourceSDKDependency216) (string, bool) {
	if len(text) > 8192 || d.SDKMethod != "PutState" {
		return "", false
	}
	out := []byte(text)
	at := 0
	calls := 0
	for at < len(text) {
		loc := proseCallStart217.FindStringIndex(text[at:])
		if loc == nil {
			break
		}
		start := at + loc[0]
		if start > 0 && asciiIdentifierByte217(text[start-1]) {
			at = start + 1
			continue
		}
		end, ok := proseCallEnd217(text, start)
		calls++
		if calls > 32 {
			return "", false
		}
		if !ok {
			maskProse217(out, start, len(out), "_UNBOUND_CALL217_")
			break
		}
		term := "_"
		if sourceWriteCall217(text[start:end], d) {
			term = d.SDKMethod
		}
		maskProse217(out, start, end, term)
		at = end
	}
	// Keep byte offsets and external quote boundaries fixed. Normalizing the
	// whole qualified target also puts its negation next to the actual target.
	intermediate := string(out)
	for _, loc := range sdkMethodWord217.FindAllStringIndex(intermediate, 64) {
		qualifier := dottedOutcomeQualifier207.FindStringIndex(intermediate[:loc[0]])
		if qualifier == nil {
			continue
		}
		start := qualifier[0]
		q := intermediate[start:loc[0]] + d.SDKMethod
		e, err := parser.ParseExpr(q)
		term := "_"
		if err == nil && sourceWriteCallee217(e, d) {
			term = d.SDKMethod
		}
		maskProse217(out, start, loc[1], term)
	}
	return string(out), true
}
func sourceSDKSuccessSpecified217(text string, d SourceSDKDependency216) (bool, bool) {
	normalized, ok := normalizeSDKMentions217(text, d)
	if !ok {
		return false, false
	}
	return sourceSDKSuccessLegacy216(normalized, d)
}

// Avoid exporting normalized text: original model fields and byte-bound source
// witnesses remain intact. Only the finite assumption-recognition result changes.
