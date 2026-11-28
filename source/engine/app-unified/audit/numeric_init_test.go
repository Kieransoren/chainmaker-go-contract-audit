package audit

import (
	"strings"
	"testing"
)

const numericFixtureHeader = "package p\nimport m \"math/big\"\ntype Limit m.Int\nvar bound *Limit\n"

func TestNumericInitSites(t *testing.T) {
	cases := []struct {
		name, source, site string
		eligible           bool
	}{
		{"literal", "func init(){bound=(*Limit)(m.NewInt(-3))}", "bound=", true},
		{"local calculation", "func init(){n:=m.NewInt(3); n=n.Lsh(n,7).Sub(n,m.NewInt(2)); bound=(*Limit)(n)}", "bound=", true},
		{"distinct runtime assignment", "func init(){bound=(*Limit)(m.NewInt(1))}\nfunc save(){bound=(*Limit)(m.NewInt(2))}", "bound=(*Limit)(m.NewInt(2))", false},
		{"initialization with later mutation", "func init(){bound=(*Limit)(m.NewInt(1))}\nfunc save(){bound=(*Limit)(m.NewInt(2))}", "bound=(*Limit)(m.NewInt(1))", true},
		{"runtime initializer method", "type State struct{}\nfunc(s State)init(){bound=(*Limit)(m.NewInt(4))}", "bound=", false},
		{"branch", "var enable bool\nfunc init(){if enable {bound=(*Limit)(m.NewInt(4))}}", "bound=", false},
		{"callback", "func init(){later:=func(){bound=(*Limit)(m.NewInt(3))}; later()}", "bound=", false},
		{"host supplied value", "var input int64\nfunc init(){bound=(*Limit)(m.NewInt(input))}", "bound=", false},
		{"unknown call", "func init(){bound=(*Limit)(source())}", "bound=", false},
		{"different receiver", "type Other struct{}\nfunc (Other)NewInt(int64)*m.Int{return nil}\nfunc init(){m:=Other{}; bound=(*Limit)(m.NewInt(1))}", "bound=", false},
		{"escaping value", "func keep(*m.Int){}\nfunc init(){n:=m.NewInt(1);keep(n);bound=(*Limit)(n)}", "bound=", false},
		{"fake arithmetic", "func init(){n:=m.NewInt(3);n=other(n);bound=(*Limit)(n)}", "bound=", false},
		{"non-numeric business state", "var active bool\nfunc init(){active=true}", "active=", false},
		{"ordinary big Int", "var ceiling *m.Int\nfunc init(){ceiling=m.NewInt(99)}", "ceiling=", true},
		{"mismatched destination cast", "type Other m.Int\nfunc init(){bound=(*Other)(m.NewInt(1))}", "bound=", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, s := qualityFixture(t, numericFixtureHeader+tc.source)
			for _, f := range Scan(s).Findings {
				if f.Category != "CM-G03" || !strings.HasPrefix(f.Evidence.Quote, tc.site) {
					continue
				}
				proof := numericInitSource(s, f)
				if (proof != nil) != tc.eligible {
					t.Fatalf("proof=%+v", proof)
				}
				if proof != nil && (ValidateEvidence(s, proof.Initializer) != nil || ValidateEvidence(s, proof.Declaration) != nil || proof.Assignment != f.Evidence) {
					t.Fatal("invalid source ranges")
				}
				return
			}
			t.Fatal("control did not produce the original rule finding")
		})
	}
}

func TestNumericInitReviewAndReadback(t *testing.T) {
	_, s := qualityFixture(t, numericFixtureHeader+"func init(){bound=(*Limit)(m.NewInt(7))}")
	f := Scan(s).Findings[0]
	record := CandidateRecord{ID: "candidate-1", Original: f, Draft: f}
	d := ReviewDecision{ID: record.ID, Disposition: "withdraw", Basis: "包级可变状态写入影响业务，违反CM-G03规则。"}
	updated, err := applyReview(s, []CandidateRecord{record}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if err != nil {
		t.Fatal(err)
	}
	c := updated[0]
	if c.NumericInit == nil || c.Disposition != "withdraw" || c.Basis == d.Basis || c.Proposal.Basis != d.Basis {
		t.Fatalf("wrong attribution: %+v", c)
	}
	r := Report{EngineDigest: EngineDigest(), Quality: &QualityReport{Candidates: updated}}
	if err := validateNumericInit(s, r); err != nil {
		t.Fatal(err)
	}
	r.Quality.Candidates[0].NumericInit = nil
	if validateNumericInit(s, r) == nil {
		t.Fatal("missing proof accepted")
	}
	r.EngineDigest = "historical"
	if err := validateNumericInit(s, r); err != nil {
		t.Fatal("historical report required a new witness")
	}
	r.Quality.Candidates[0] = c
	r.Quality.Candidates[0].Basis = d.Basis
	if validateNumericInit(s, r) == nil {
		t.Fatal("contradictory basis accepted")
	}
	c.NumericInit.Name = "different"
	r.Quality.Candidates[0] = c
	if validateNumericInit(s, r) == nil {
		t.Fatal("forged witness accepted")
	}
	record.Proposal = &d
	record.Checks = []string{"DIFFERENT_SOURCE_CHECK"}
	resolveNumericInit(s, &record)
	if record.NumericInit != nil {
		t.Fatal("independent check erased")
	}
}
