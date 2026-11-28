package rangeproof

import (
	"fmt"
	"math"
	"math/rand"
	"sync"
	"testing"
)

func TestRecordedRejectPolarity(t *testing.T) {
	spec := Spec{"parsed", 64, 1, 90}
	for _, tt := range []struct {
		expr             string
		when, equivalent bool
	}{
		{"parsed<1||parsed>90", true, true},
		{"parsed<1||parsed>90", false, false},
		{"parsed>=1&&parsed<=90", false, true},
		{"!(parsed<1||parsed>90)", false, true},
		{"90<parsed||1>parsed", true, true},
		{"parsed<1&&parsed>90", true, false},
		{"parsed<0||parsed>90", true, false},
		{"parsed<=1||parsed>=90", true, false},
	} {
		r, err := Prove(spec, Proposal{tt.expr, tt.when})
		if err != nil || (r.Status == "EQUIVALENT_IN_BOUND_DOMAIN") != tt.equivalent {
			t.Fatalf("%+v => %+v %v", tt, r, err)
		}
		if !tt.equivalent && len(r.Witnesses) == 0 {
			t.Fatal("missing explicit counterexample")
		}
	}
}
func TestIntervalProofMatchesIndependentExhaustiveInt8(t *testing.T) {
	rng := rand.New(rand.NewSource(206))
	check := func(expr string, rejectTrue bool, oracle func(int64) bool) {
		t.Helper()
		r, e := Prove(Spec{"units", 8, -12, 42}, Proposal{expr, rejectTrue})
		if e != nil {
			t.Fatal(e)
		}
		exact := true
		for x := int64(-128); x <= 127; x++ {
			if (oracle(x) == rejectTrue) != (x < -12 || x > 42) {
				exact = false
			}
		}
		if (r.Status == "EQUIVALENT_IN_BOUND_DOMAIN") != exact {
			t.Fatalf("%s %v %+v", expr, rejectTrue, r)
		}
		for _, w := range r.Witnesses {
			if w.RequiredReject == w.ProposedReject {
				t.Fatal("not a counterexample")
			}
		}
	}
	for i := 0; i < 120; i++ {
		a, b := int64(rng.Intn(400)-200), int64(rng.Intn(400)-200)
		check(fmt.Sprintf("units < %d || units > %d", a, b), i%2 == 0, func(x int64) bool { return x < a || x > b })
		check(fmt.Sprintf("!(units>=%d&&units<=%d)", a, b), i%2 != 0, func(x int64) bool { return !(x >= a && x <= b) })
		check(fmt.Sprintf("units==%d||units!=%d", a, b), i%2 == 0, func(x int64) bool { return x == a || x != b })
	}
}
func TestSignedEndpointsAndRenamedBinding(t *testing.T) {
	for _, bits := range []int{8, 16, 32, 64} {
		lo, hi, _ := domain(bits)
		r, e := Prove(Spec{"incoming", bits, lo, hi}, Proposal{fmt.Sprintf("incoming < %d || incoming > %d", lo, hi), true})
		if e != nil || r.Status != "EQUIVALENT_IN_BOUND_DOMAIN" {
			t.Fatalf("%d %+v %v", bits, r, e)
		}
	}
	r, e := Prove(Spec{"v", 64, math.MinInt64, math.MinInt64}, Proposal{"v != -9223372036854775808", true})
	if e != nil || r.Status != "EQUIVALENT_IN_BOUND_DOMAIN" {
		t.Fatal(r, e)
	}
	r, e = Prove(Spec{"v", 64, math.MaxInt64, math.MaxInt64}, Proposal{"v != 9223372036854775807", true})
	if e != nil || r.Status != "EQUIVALENT_IN_BOUND_DOMAIN" {
		t.Fatal(r, e)
	}
}
func TestRefusesUnprovedExpressionsAndBindings(t *testing.T) {
	for _, expr := range []string{"parsed+1>90", "f(parsed)>90", "int8(parsed)>90", "other<1||parsed>90", "parsed>math.MaxInt", "parsed<9223372036854775808", "parsed<=true", "", "parsed<1;panic(1)"} {
		if r, e := Prove(Spec{"parsed", 64, 1, 90}, Proposal{expr, true}); e == nil || r.Status != "UNRESOLVED" {
			t.Fatalf("accepted %q %+v %v", expr, r, e)
		}
	}
	for _, spec := range []Spec{{"x", 0, 1, 90}, {"x", 8, -129, 90}, {"x", 64, 90, 1}, {"true", 64, 1, 90}, {"x.y", 64, 1, 90}} {
		if _, e := Prove(spec, Proposal{"x<1", true}); e == nil {
			t.Fatal("invalid binding accepted", spec)
		}
	}
}
func TestConcurrentRequestsAreIndependent(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("input%d", i)
			for j := 0; j < 50; j++ {
				r, e := Prove(Spec{name, 64, -10, 10}, Proposal{name + "< -10||" + name + ">10", true})
				if e != nil || r.Status != "EQUIVALENT_IN_BOUND_DOMAIN" {
					t.Errorf("%+v %v", r, e)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}
