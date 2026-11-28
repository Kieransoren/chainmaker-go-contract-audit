package audit

import (
	"strings"
	"testing"
)

func TestCompoundNumericEvidenceWithoutAcceptingStringAppend(t *testing.T) {
	for _, v := range []struct {
		source, quote string
		want          bool
	}{
		{`package p;func f(balance,amount int){balance-=amount}`, `balance-=amount`, true},
		{`package p;import "strconv";func f(raw string,amount int){balance,e:=strconv.Atoi(raw);_ = e;balance+=amount}`, `balance+=amount`, true},
		{`package p;func f(value uint64) uint8 {return uint8(value)}`, `uint8(value)`, true},
		{`package p;func f(value uint64) uint16 {return uint16(value)}`, `uint16(value)`, true},
		{`package p;func uint16(v int) int{return v};func f(value int) int{return uint16(value)}`, `uint16(value)`, false},
		{`package p;func f(value,suffix string){value+=suffix}`, `value+=suffix`, false},
	} {
		s := fixture(t, v.source, "")
		f := s.Manifest.Files[0]
		a := strings.Index(string(f.Data), v.quote)
		e := Evidence{File: f.Path, Start: a, End: a + len(v.quote), StartLine: 1, EndLine: 1, Quote: v.quote}
		checks := candidateChecks(s, Finding{Category: "CM-G05", Evidence: e}, sdkReference(s))
		matched := !strings.Contains(strings.Join(checks, ","), "CATEGORY_EVIDENCE_OPERATION_MISMATCH")
		if matched != v.want {
			t.Fatal(v, checks)
		}
	}
}
