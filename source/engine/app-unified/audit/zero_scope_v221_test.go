package audit

import (
	"strconv"
	"strings"
	"testing"
)

func TestV221ZeroLowerEndpoint(t *testing.T) {
	for _, parser := range []string{"ParseUint", "ParseInt"} {
		t.Run(parser, func(t *testing.T) {
			text := strings.Replace(numericSource218, "q<9", "q<0", 1)
			if parser == "ParseInt" {
				text = strings.ReplaceAll(text, "ParseUint", "ParseInt")
				text = strings.ReplaceAll(text, "(uint64,error)", "(int64,error)")
			}
			s, f := numericScopeFixture220(t, text)
			s.Policy.Numeric["q"] = Range{0, 180}
			p := modularScopeProof220(s, f)
			if p == nil || p.Input != "0" || p.Residue != 0 || !p.ParseSucceeds || !p.GuardsAllow || !p.BusinessAllows || p.UpperBoundBypass {
				t.Fatal("legitimate zero not bound", p)
			}
			if !strings.Contains(strings.ToLower(p.Scope), "nonnegative") {
				t.Error("ZERO_WITNESS_SCOPE_STILL_SAYS_POSITIVE")
			}
			// Independent native Go arithmetic; this does not execute the SDK source.
			for _, input := range []string{"0", "180", "265"} {
				var n uint64
				if parser == "ParseUint" {
					v, e := strconv.ParseUint(input, 10, 64)
					if e != nil {
						t.Fatal(e)
					}
					n = v
				} else {
					v, e := strconv.ParseInt(input, 10, 64)
					if e != nil {
						t.Fatal(e)
					}
					n = uint64(v)
				}
				q := uint8(n)
				allows := q <= 180
				business := n <= 180
				if !allows || ((input == "265") == business) {
					t.Fatal("native arithmetic control", input, q, business)
				}
			}
			bad := "任何 n mod 256 落在 [0,180] 的输入都会绕过声明的上界检查。"
			f.Reason = bad
			w := modularScopeWitnesses220(s, f, bad)
			if len(w) != 2 || w[0].Field != "reason" || w[1].Field != "basis" {
				t.Fatal("zero must block actual fields", w)
			}
			f.Reason = "任何 n>180 且 n mod 256 落在 [0,180] 的输入都会绕过声明的上界检查。"
			if len(modularScopeWitnesses220(s, f, "")) != 0 {
				t.Fatal("correct original scope refused")
			}
		})
	}
}

func TestV221PositiveAndUnsupportedLowerEndpointControls(t *testing.T) {
	s, f := numericScopeFixture220(t, numericSource218)
	if p := modularScopeProof220(s, f); p == nil || p.Input != "9" {
		t.Fatal("positive baseline lost", p)
	}
	text := strings.Replace(numericSource218, "q<9", "q< -1", 1)
	s, f = numericScopeFixture220(t, text)
	s.Policy.Numeric["q"] = Range{-1, 180}
	if modularScopeProof220(s, f) != nil {
		t.Fatal("unsupported negative domain acquired a proof")
	}
}
