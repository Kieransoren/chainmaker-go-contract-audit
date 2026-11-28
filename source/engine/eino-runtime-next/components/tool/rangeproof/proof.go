// Package rangeproof checks a finite, decidable predicate language. It never
// evaluates uploaded Go code, invokes an SDK, or approves a complete patch.
package rangeproof

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"math/big"
	"sort"
	"strconv"
)

type Spec struct {
	Variable string `json:"variable"`
	Bits     int    `json:"parse_bits"`
	Min      int64  `json:"min"`
	Max      int64  `json:"max"`
}
type Proposal struct {
	Expression     string `json:"expression"`
	RejectWhenTrue bool   `json:"reject_when_true"`
}
type Witness struct {
	Input          string `json:"input"`
	Predicate      bool   `json:"predicate"`
	ProposedReject bool   `json:"proposed_reject"`
	RequiredReject bool   `json:"required_reject"`
}
type Result struct {
	Version          string    `json:"version"`
	Status           string    `json:"status"`
	ExpressionSHA256 string    `json:"expression_sha256"`
	Representatives  int       `json:"representatives"`
	Witnesses        []Witness `json:"witnesses"`
	Scope            string    `json:"scope"`
}
type node struct {
	op          token.Token
	left, right *node
	variable    bool
	constant    int64
}
type checker struct {
	variable string
	nodes    int
	cuts     map[int64]bool
}

func (c *checker) count(depth int) error {
	c.nodes++
	if c.nodes > 256 || depth > 32 {
		return errors.New("PREDICATE_COMPLEXITY_LIMIT")
	}
	return nil
}
func integer(e ast.Expr) (int64, bool) {
	if p, ok := e.(*ast.ParenExpr); ok {
		return integer(p.X)
	}
	sign := int64(1)
	if u, ok := e.(*ast.UnaryExpr); ok {
		if u.Op != token.ADD && u.Op != token.SUB {
			return 0, false
		}
		if u.Op == token.SUB {
			sign = -1
		}
		e = u.X
	}
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return 0, false
	}
	v, ok := new(big.Int).SetString(lit.Value, 0)
	if !ok {
		return 0, false
	}
	if sign < 0 {
		v.Neg(v)
	}
	if !v.IsInt64() {
		return 0, false
	}
	return v.Int64(), true
}
func (c *checker) operand(e ast.Expr, depth int) (*node, error) {
	if err := c.count(depth); err != nil {
		return nil, err
	}
	if p, ok := e.(*ast.ParenExpr); ok {
		return c.operand(p.X, depth+1)
	}
	if id, ok := e.(*ast.Ident); ok && id.Name == c.variable {
		return &node{variable: true}, nil
	}
	if v, ok := integer(e); ok {
		c.cuts[v] = true
		return &node{constant: v}, nil
	}
	return nil, errors.New("UNSUPPORTED_NUMERIC_OPERAND")
}
func (c *checker) boolean(e ast.Expr, depth int) (*node, error) {
	if err := c.count(depth); err != nil {
		return nil, err
	}
	if p, ok := e.(*ast.ParenExpr); ok {
		return c.boolean(p.X, depth+1)
	}
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.NOT {
		n, err := c.boolean(u.X, depth+1)
		return &node{op: token.NOT, left: n}, err
	}
	b, ok := e.(*ast.BinaryExpr)
	if !ok {
		return nil, errors.New("UNSUPPORTED_BOOLEAN_EXPRESSION")
	}
	var a, z *node
	var err error
	if b.Op == token.LAND || b.Op == token.LOR {
		a, err = c.boolean(b.X, depth+1)
		if err == nil {
			z, err = c.boolean(b.Y, depth+1)
		}
	} else {
		switch b.Op {
		case token.LSS, token.LEQ, token.GTR, token.GEQ, token.EQL, token.NEQ:
		default:
			return nil, errors.New("UNSUPPORTED_COMPARISON")
		}
		a, err = c.operand(b.X, depth+1)
		if err == nil {
			z, err = c.operand(b.Y, depth+1)
		}
	}
	if err != nil {
		return nil, err
	}
	return &node{op: b.Op, left: a, right: z}, nil
}
func (n *node) number(x int64) int64 {
	if n.variable {
		return x
	}
	return n.constant
}
func (n *node) truth(x int64) bool {
	switch n.op {
	case token.NOT:
		return !n.left.truth(x)
	case token.LAND:
		return n.left.truth(x) && n.right.truth(x)
	case token.LOR:
		return n.left.truth(x) || n.right.truth(x)
	case token.LSS:
		return n.left.number(x) < n.right.number(x)
	case token.LEQ:
		return n.left.number(x) <= n.right.number(x)
	case token.GTR:
		return n.left.number(x) > n.right.number(x)
	case token.GEQ:
		return n.left.number(x) >= n.right.number(x)
	case token.EQL:
		return n.left.number(x) == n.right.number(x)
	case token.NEQ:
		return n.left.number(x) != n.right.number(x)
	}
	panic("compiled predicate invariant")
}
func domain(bits int) (int64, int64, bool) {
	if bits == 64 {
		return math.MinInt64, math.MaxInt64, true
	}
	if bits != 8 && bits != 16 && bits != 32 {
		return 0, 0, false
	}
	high := int64(1) << (uint(bits) - 1)
	return -high, high - 1, true
}

// Prove covers the entire declared signed integer domain, not just examples.
// Truth values in this language change only at integer comparison constants.
// For each constant, its value and immediate neighbours represent every cell
// of that partition. Arithmetic, calls, casts and other identifiers are refused.
func Prove(spec Spec, proposal Proposal) (Result, error) {
	sum := sha256.Sum256([]byte(proposal.Expression))
	r := Result{Version: "range-advice-proof/0.1", Status: "UNRESOLVED", ExpressionSHA256: hex.EncodeToString(sum[:]), Witnesses: []Witness{}, Scope: "Only exact Boolean rejection equivalence over the bound signed parse domain and closed integer range. No insertion-point, parse-error, SDK-success, persistence, concurrency or complete-patch proof."}
	low, high, ok := domain(spec.Bits)
	if !ok || spec.Min > spec.Max || spec.Min < low || spec.Max > high {
		return r, errors.New("INVALID_SOURCE_RANGE_DOMAIN")
	}
	id, e := parser.ParseExpr(spec.Variable)
	name, isID := id.(*ast.Ident)
	if e != nil || !isID || name.Name != spec.Variable || spec.Variable == "true" || spec.Variable == "false" || spec.Variable == "nil" || spec.Variable == "iota" {
		return r, errors.New("INVALID_BOUND_VARIABLE")
	}
	if len(proposal.Expression) == 0 || len(proposal.Expression) > 8192 {
		return r, errors.New("PREDICATE_BYTES_LIMIT")
	}
	expr, e := parser.ParseExpr(proposal.Expression)
	if e != nil {
		return r, errors.New("INVALID_PREDICATE_SYNTAX")
	}
	c := checker{variable: spec.Variable, cuts: map[int64]bool{spec.Min: true, spec.Max: true}}
	n, e := c.boolean(expr, 0)
	if e != nil {
		return r, e
	}
	points := map[int64]bool{low: true, high: true}
	for v := range c.cuts {
		if v >= low && v <= high {
			points[v] = true
		}
		if v > math.MinInt64 && v-1 >= low && v-1 <= high {
			points[v-1] = true
		}
		if v < math.MaxInt64 && v+1 >= low && v+1 <= high {
			points[v+1] = true
		}
	}
	values := make([]int64, 0, len(points))
	for v := range points {
		values = append(values, v)
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	r.Representatives = len(values)
	seen := map[bool]bool{}
	for _, x := range values {
		truth := n.truth(x)
		reject := truth == proposal.RejectWhenTrue
		required := x < spec.Min || x > spec.Max
		if reject != required && !seen[required] {
			seen[required] = true
			r.Witnesses = append(r.Witnesses, Witness{strconv.FormatInt(x, 10), truth, reject, required})
		}
	}
	if len(r.Witnesses) > 0 {
		r.Status = "COUNTEREXAMPLE"
	} else {
		r.Status = "EQUIVALENT_IN_BOUND_DOMAIN"
	}
	return r, nil
}
