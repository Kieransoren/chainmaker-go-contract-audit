// Package stringproof checks a finite pure expression language without executing
// contract code. Identity is symbolic; finite tests only produce counterexamples.
package stringproof

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

const Policy = "bound-string-expression-identity/1.0"
const Scope = "Mathematical expression identity over all Go string byte sequences for the HOST-bound parameter value. Only literals, parameter, concatenation, and canonical DSL strings.TrimSpace/ToLower/ToUpper. Not source import/type resolution, original-entry/assignment-position proof, admitted business input, policy permission, complete repair, SDK effects, code execution or patch approval."

type Result struct {
	Status string  `json:"status"`
	Input  *string `json:"counterexample_input,omitempty"`
	Output *string `json:"counterexample_output,omitempty"`
	Reason string  `json:"reason,omitempty"`
	Scope  string  `json:"scope"`
}

type algebra struct {
	count    int
	constant string
	linear   bool
}

func operation(name, value string) string {
	switch name {
	case "TrimSpace":
		return strings.TrimSpace(value)
	case "ToLower":
		return strings.ToLower(value)
	case "ToUpper":
		return strings.ToUpper(value)
	}
	return value
}

func inspect(ctx context.Context, e ast.Expr, parameter string, budget *int, depth int) (algebra, error) {
	if err := ctx.Err(); err != nil {
		return algebra{}, err
	}
	*budget--
	if *budget < 0 || depth > 16 {
		return algebra{}, errors.New("EXPRESSION_COMPLEXITY_LIMIT")
	}
	switch v := e.(type) {
	case *ast.ParenExpr:
		return inspect(ctx, v.X, parameter, budget, depth+1)
	case *ast.Ident:
		if v.Name == parameter {
			return algebra{count: 1, linear: true}, nil
		}
	case *ast.BasicLit:
		if v.Kind == token.STRING {
			text, err := strconv.Unquote(v.Value)
			if err == nil {
				return algebra{constant: text, linear: true}, nil
			}
		}
	case *ast.BinaryExpr:
		if v.Op != token.ADD {
			break
		}
		left, err := inspect(ctx, v.X, parameter, budget, depth+1)
		if err != nil {
			return algebra{}, err
		}
		right, err := inspect(ctx, v.Y, parameter, budget, depth+1)
		if err != nil {
			return algebra{}, err
		}
		return algebra{count: left.count + right.count, constant: left.constant + right.constant, linear: left.linear && right.linear}, nil
	case *ast.CallExpr:
		selector, ok := v.Fun.(*ast.SelectorExpr)
		if !ok || v.Ellipsis.IsValid() || len(v.Args) != 1 {
			break
		}
		pkg, ok := selector.X.(*ast.Ident)
		if !ok || pkg.Name != "strings" || (selector.Sel.Name != "TrimSpace" && selector.Sel.Name != "ToLower" && selector.Sel.Name != "ToUpper") {
			break
		}
		child, err := inspect(ctx, v.Args[0], parameter, budget, depth+1)
		if err != nil {
			return algebra{}, err
		}
		if child.linear && child.count == 0 {
			return algebra{constant: operation(selector.Sel.Name, child.constant), linear: true}, nil
		}
		return algebra{linear: false}, nil
	}
	return algebra{}, errors.New("EXPRESSION_OUTSIDE_CLOSED_LANGUAGE")
}

// eval is reached only after every node passed inspect's closed language.
func eval(e ast.Expr, parameter, input string) string {
	switch v := e.(type) {
	case *ast.ParenExpr:
		return eval(v.X, parameter, input)
	case *ast.Ident:
		return input
	case *ast.BasicLit:
		s, _ := strconv.Unquote(v.Value)
		return s
	case *ast.BinaryExpr:
		return eval(v.X, parameter, input) + eval(v.Y, parameter, input)
	case *ast.CallExpr:
		return operation(v.Fun.(*ast.SelectorExpr).Sel.Name, eval(v.Args[0], parameter, input))
	}
	panic("closed expression invariant")
}

func Prove(ctx context.Context, parameter, expression string) (Result, error) {
	result := Result{Status: "UNRESOLVED", Scope: Scope}
	if ctx == nil {
		return result, errors.New("CONTEXT_REQUIRED")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if !token.IsIdentifier(parameter) || parameter == "_" || len(expression) > 1024 || strings.TrimSpace(expression) == "" {
		result.Reason = "EXPRESSION_OR_PARAMETER_INVALID"
		return result, nil
	}
	e, err := parser.ParseExpr(expression)
	if err != nil {
		result.Reason = "EXPRESSION_PARSE_INVALID"
		return result, nil
	}
	budget := 128
	shape, err := inspect(ctx, e, parameter, &budget, 0)
	if err != nil {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		result.Reason = err.Error()
		return result, nil
	}
	if shape.linear && shape.count == 1 && shape.constant == "" {
		result.Status = "IDENTITY_PROVED"
		return result, nil
	}
	for _, input := range []string{"", "X", " A ", "a", "A", "é", "É", "\x00", "0009", "\u2003x\u2003", "中文"} {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		output := eval(e, parameter, input)
		if output != input {
			result.Status = "NON_IDENTITY_COUNTEREXAMPLE"
			result.Input = &input
			result.Output = &output
			return result, nil
		}
	}
	result.Reason = "NO_SYMBOLIC_IDENTITY_OR_FINITE_COUNTEREXAMPLE"
	return result, nil
}
