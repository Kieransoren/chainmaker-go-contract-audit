package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalStringEncodingBoundary(t *testing.T) {
	t.Run("json-loss-counterexample", func(t *testing.T) {
		a, b := LocalStringExpr{{Kind: "literal", Value: string([]byte{0xff})}}, LocalStringExpr{{Kind: "literal", Value: string([]byte{0xfe})}}
		if a[0].Value == b[0].Value || string(JSON(a)) != string(JSON(b)) {
			t.Fatal("expected distinct Go strings collapsing under JSON encoding")
		}
		var decoded LocalStringExpr
		if err := json.Unmarshal(JSON(a), &decoded); err != nil || decoded[0].Value == a[0].Value {
			t.Fatal("loss counterexample not reproduced", err)
		}
	})
	for _, tc := range []struct {
		name, literal string
		supported     bool
	}{
		{"invalid-ff", `"\xff"`, false}, {"invalid-fe", `"\xfe"`, false}, {"nul", `"\x00"`, true}, {"unicode", `"旧值"`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := localStringFixture(t, fmt.Sprintf("package contract;func decorate(body string)string{return %s+body}", tc.literal))
			p := sourceLocalStringProof(s, f)
			if (p != nil) != tc.supported {
				t.Fatalf("source literal cannot be represented losslessly in proof JSON: supported=%v want=%v", p != nil, tc.supported)
			}
			if p == nil {
				return
			}
			var restored LocalStringProof
			if err := json.Unmarshal(JSON(p), &restored); err != nil {
				t.Fatal(err)
			}
			before, ok := evalLocalStringExpr(p.Paths[0].Returned, "B", nil)
			after, yes := evalLocalStringExpr(restored.Paths[0].Returned, "B", nil)
			if !ok || !yes || before != after || VerifyLocalStringProof(s, f, &restored) != nil {
				t.Fatal("serialized proof changed Go string bytes")
			}
		})
	}
}

func TestLocalStringDependenceWitnessAndScope(t *testing.T) {
	s, f := adviceReferenceFinding(t)
	p := sourceLocalStringProof(s, f)
	if p == nil || p.Dependence == nil {
		t.Fatal("missing dependence result")
	}
	d := p.Dependence
	if d.Status != localReturnWitness || d.First == nil || d.Second == nil || d.First.Input != d.Second.Input || d.First.Returned == d.Second.Returned {
		t.Fatal("invalid positive witness", string(JSON(d)))
	}
	for _, o := range []*LocalStringObservation{d.First, d.Second} {
		path := p.Paths[o.PathIndex]
		// Use the independent test substitution function and exact branch guards.
		if localStringValue(t, path.Returned, o.Input, o.EntryGlobals) != o.Returned {
			t.Fatal("wrong concrete return")
		}
		for _, c := range path.Conditions {
			a, b := localStringValue(t, c.Left, o.Input, o.EntryGlobals), localStringValue(t, c.Right, o.Input, o.EntryGlobals)
			if c.Operator == "==" && a != b || c.Operator == "!=" && a == b {
				t.Fatal("unsatisfied witness guard")
			}
		}
	}
	if err := VerifyLocalStringDependence(s, f, d); err != nil {
		t.Fatal(err)
	}
	if d.CheckedStates > 216 || !strings.Contains(d.Scope, "not deployed reachable") {
		t.Fatal("search/scope boundary")
	}
	for _, change := range []func(*LocalStringDependence){
		func(v *LocalStringDependence) { v.First.Returned = "forged" },
		func(v *LocalStringDependence) { v.First.EntryGlobals["shard.last"] = "forged" },
		func(v *LocalStringDependence) { v.Status = "LEDGER_COMMITTED" },
		func(v *LocalStringDependence) { v.ProofSHA = "stale" },
	} {
		var altered LocalStringDependence
		if json.Unmarshal(JSON(d), &altered) != nil {
			t.Fatal("copy")
		}
		change(&altered)
		if VerifyLocalStringDependence(s, f, &altered) == nil {
			t.Fatal("forged dependence accepted")
		}
	}
}

func TestLocalStringDependenceIndependenceAndUnknown(t *testing.T) {
	for _, tc := range []struct{ name, code, status string }{
		{"pure", `package contract;func decorate(body string)string{return body}`, localReturnIndependent},
		{"normalized-equal", `package contract;var last string;func decorate(body string)string{if last=="A"{return ""+body};return body+""}`, localReturnIndependent},
		{"overwrite", `package contract;var last string;func decorate(body string)string{last=body;if last==""{return body};return last+":"+body}`, localReturnIndependent},
		{"contradiction", `package contract;var last string;func decorate(body string)string{if last=="A"{if last=="B"{return last+body}};return body}`, localReturnNoWitness},
		{"branch-literal", `package contract;var last string;func decorate(body string)string{if last=="rare-branch"{return last+body};return body}`, localReturnWitness},
		{"two-globals", `package contract;var left string;var right string;func decorate(body string)string{return left+right+body}`, localReturnWitness},
		{"three-globals-limit", `package contract;var a string;var b string;var c string;func decorate(body string)string{return a+b+c+body}`, "UNRESOLVED_GLOBAL_LIMIT"},
		{"finite-domain-miss", `package contract;var last string;func decorate(body string)string{if last=="k1"{return body};if last=="k2"{return body};if last=="k3"{return body};if last=="k4"{return last+body};return body}`, localReturnNoWitness},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := localStringFixture(t, tc.code)
			p := sourceLocalStringProof(s, f)
			if p == nil || p.Dependence == nil {
				t.Fatal("proof missing")
			}
			d := p.Dependence
			if d.Status != tc.status {
				t.Fatalf("want %s got %s: %s", tc.status, d.Status, JSON(d))
			}
			if d.Status != localReturnWitness && (d.First != nil || d.Second != nil) {
				t.Fatal("nonpositive outcome carries witness")
			}
			if d.Status == localReturnIndependent && d.CheckedStates != 0 {
				t.Fatal("finite samples misrepresented as universal structural certificate")
			}
			if tc.name == "finite-domain-miss" {
				if !d.DomainTruncated {
					t.Fatal("unreported domain truncation")
				}
				o, ok := observeLocalString(p, "B", map[string]string{"last": "k4"})
				if !ok || o.Returned != "k4B" {
					t.Fatal("negative control must actually depend outside searched domain")
				}
			}
		})
	}
}

func TestLocalStringDependencePersistenceAndLegacy(t *testing.T) {
	store := Store{Root: t.TempDir()}
	r, err := Run(context.Background(), store, Request{Path: filepath.Join("testdata", "precondition-effect", "source"), Project: "dependence", Mode: "audit", Model: ModelConfig{Kind: "off"}})
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Source(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	c := r.Quality.Candidates[0]
	p := c.LocalStringProof
	if p == nil {
		t.Fatal("missing report proof")
	}
	legacy := *p
	legacy.Dependence = nil
	legacy.Policy = "bounded-local-string-symbolic-paths/1.0"
	legacy.ID = ""
	legacy.ID = "ls_" + Hash(JSON(legacy))
	if err = VerifyLocalStringProof(s, c.Draft, &legacy); err != nil {
		t.Fatal("old representation rejected", err)
	}
	old := r
	old.ID = NewID()
	old.Quality = &QualityReport{Candidates: []CandidateRecord{{Draft: c.Draft, LocalStringProof: &legacy}}}
	if err = store.Save(old, s); err != nil {
		t.Fatal(err)
	}
	loaded, _, err := store.Load(old.ID)
	if err != nil || loaded.Quality.Candidates[0].LocalStringProof.Dependence != nil {
		t.Fatal("old proof upgraded", err)
	}
	// Removing the newer effect-scope header must not bypass proof validation.
	r.Quality.EffectScopePolicy = ""
	r.Quality.EffectScopes = nil
	r.Quality.Candidates[0].LocalStringProof.Dependence.First.Returned = "tampered"
	dir, _ := store.Dir(r.ID)
	if err = os.WriteFile(filepath.Join(dir, "report.json"), JSON(r), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = store.Load(r.ID); err == nil {
		t.Fatal("tampered persisted witness accepted")
	}
	r.ID = NewID()
	if err = store.Save(r, s); err == nil {
		t.Fatal("tampered witness saved")
	}
}
