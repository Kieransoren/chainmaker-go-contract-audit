package rangeproof

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

const source = `package p
import("strconv";"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk")
func persist(raw string) int {parsed,err:=strconv.ParseInt(raw,10,64);if err!=nil{return sdk.Error(err.Error())};narrowed:=int8(parsed);if narrowed<1||narrowed>90{return sdk.Error("range")};return 0}
`

func TestSourceBindingAndActualCounterexample(t *testing.T) {
	b, e := BindSource([]byte(source), "persist", 1, 90)
	if e != nil {
		t.Fatal(e)
	}
	if b.Spec != (Spec{"parsed", 64, 1, 90}) || b.Quote != source[b.StartByte:b.EndByte] || b.SourceSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(source))) {
		t.Fatal("incomplete binding", b)
	}
	r, e := Prove(b.Spec, Proposal{"parsed<1||parsed>90", false})
	if e != nil || r.Status != "COUNTEREXAMPLE" || len(r.Witnesses) != 2 {
		t.Fatal(r, e)
	}
}
func TestAliasedImportsAndRenamedVariables(t *testing.T) {
	renamed := strings.NewReplacer(`"strconv"`, `num "strconv"`, `"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"`, `cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"`, "strconv.", "num.", "sdk.", "cm.", "parsed", "incoming", "narrowed", "bounded").Replace(source)
	b, e := BindSource([]byte(renamed), "persist", 1, 90)
	if e != nil || b.Spec.Variable != "incoming" {
		t.Fatal(b, e)
	}
	r, e := Prove(b.Spec, Proposal{"incoming >= 1 && incoming <= 90", false})
	if e != nil || r.Status != "EQUIVALENT_IN_BOUND_DOMAIN" {
		t.Fatal(r, e)
	}
}
func TestRefusesWrongSourcePolicyShadowingAndTransforms(t *testing.T) {
	for _, mutant := range []string{
		strings.Replace(source, "int8(parsed)", "int8(parsed+1)", 1),
		strings.Replace(source, "if err!=nil{return sdk.Error(err.Error())};", "", 1),
		strings.Replace(source, "ParseInt(raw,10,64)", "ParseInt(raw,16,64)", 1),
		strings.Replace(source, "narrowed<1", "narrowed<0", 1),
		strings.Replace(source, "narrowed<1||narrowed>90", "narrowed<1&&narrowed>90", 1),
		strings.Replace(source, "parsed,err:=", "strconv:=fake;parsed,err:=", 1),
		strings.Replace(source, "parsed,err:=", "sdk:=fake;parsed,err:=", 1),
		strings.Replace(source, "narrowed:=int8(parsed)", "int8:=fake;narrowed:=int8(parsed)", 1),
		source + "func persist(){}",
	} {
		if b, e := BindSource([]byte(mutant), "persist", 1, 90); e == nil {
			t.Fatal("unproved source accepted", b, mutant)
		}
	}
	if _, e := BindSource([]byte(source), "persist", 0, 90); e == nil {
		t.Fatal("wrong policy accepted")
	}
}
