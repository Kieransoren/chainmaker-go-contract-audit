package stringproof

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

func TestIdentityRequiresSymbolicProof(t *testing.T) {
	for _, expression := range []string{`raw`, `(raw)`, `""+raw`, `raw+""`, `""+(raw+"")`, `strings.TrimSpace(" ")+raw`, `raw+strings.ToLower("")`} {
		t.Run(expression, func(t *testing.T) {
			r, e := Prove(context.Background(), "raw", expression)
			if e != nil || r.Status != "IDENTITY_PROVED" || r.Input != nil {
				t.Fatal(r, e)
			}
		})
	}
}
func TestNonIdentityHasRecomputedMathematicalCounterexample(t *testing.T) {
	rows := []struct {
		expression string
		reference  func(string) string
	}{
		{`strings.TrimSpace(raw)`, strings.TrimSpace}, {`strings.ToLower(raw)`, strings.ToLower}, {`strings.ToUpper(raw)`, strings.ToUpper},
		{`"prefix"+raw`, func(s string) string { return "prefix" + s }}, {`raw+raw`, func(s string) string { return s + s }},
		{`""`, func(string) string { return "" }}, {`strings.ToLower(strings.ToUpper(raw))`, func(s string) string { return strings.ToLower(strings.ToUpper(s)) }},
	}
	for _, row := range rows {
		t.Run(row.expression, func(t *testing.T) {
			r, e := Prove(context.Background(), "raw", row.expression)
			if e != nil || r.Status != "NON_IDENTITY_COUNTEREXAMPLE" || r.Input == nil || r.Output == nil || row.reference(*r.Input) != *r.Output || *r.Input == *r.Output {
				t.Fatal(r, e)
			}
		})
	}
}
func TestUnsupportedNeverBecomesIdentityFromFiniteAgreement(t *testing.T) {
	for _, expression := range []string{`other`, `custom(raw)`, `fmt.Sprint(raw)`, `raw[:len(raw)]`, `string([]byte(raw))`, `strings.ReplaceAll(raw,"a","b")`, `strings.TrimSpace(raw... )`, `raw + 1`, `func()string{return raw}()`} {
		t.Run(expression, func(t *testing.T) {
			r, e := Prove(context.Background(), "raw", expression)
			if e != nil || r.Status != "UNRESOLVED" || r.Input != nil {
				t.Fatal(r, e)
			}
		})
	}
}
func TestBoundsAndCancellation(t *testing.T) {
	for _, expression := range []string{strings.Repeat("(", 32) + "raw" + strings.Repeat(")", 32), strings.Repeat("raw+", 100) + "raw", strings.Repeat(" ", 1025)} {
		r, e := Prove(context.Background(), "raw", expression)
		if e != nil || r.Status != "UNRESOLVED" {
			t.Fatal(r, e)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := Prove(ctx, "raw", "raw"); e != context.Canceled {
		t.Fatal(e)
	}
}

const source = `package p
func init(){panic("must not execute source")}
func persist(raw string)string{return raw}
`

func bound(t *testing.T) *BoundTool {
	t.Helper()
	v, e := NewBoundTool([]byte(source), "persist", "raw")
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func proposal(t *testing.T, b *BoundTool, expr string) string {
	t.Helper()
	raw, e := json.Marshal(Proposal{b.Binding().ID, expr})
	if e != nil {
		t.Fatal(e)
	}
	return string(raw)
}
func TestSourceBindingIsImmutableAndInvokable(t *testing.T) {
	raw := []byte(source)
	b, e := NewBoundTool(raw, "persist", "raw")
	if e != nil {
		t.Fatal(e)
	}
	binding := b.Binding()
	raw[0] = 'x'
	if b.Binding() != binding || binding.Quote != `func persist(raw string)string{return raw}` || binding.Policy != Policy || binding.ID == "" {
		t.Fatal(binding)
	}
	info, e := b.Info(context.Background())
	if e != nil || info.Name != "verify_bound_string_identity" {
		t.Fatal(info, e)
	}
	result, e := b.InvokableRun(context.Background(), proposal(t, b, `""+raw`))
	var value Output
	if e != nil || json.Unmarshal([]byte(result), &value) != nil || value.Binding != binding || value.Proof.Status != "IDENTITY_PROVED" {
		t.Fatal(result, e)
	}
}
func TestBindingDoesNotAcceptForeignSourceOrFunction(t *testing.T) {
	b := bound(t)
	foreign, e := NewBoundTool([]byte(strings.Replace(source, "return raw", "return raw+\"x\"", 1)), "persist", "raw")
	if e != nil {
		t.Fatal(e)
	}
	if _, e := foreign.InvokableRun(context.Background(), proposal(t, b, "raw")); e == nil {
		t.Fatal("foreign binding accepted")
	}
	for _, s := range []string{`package p;func persist(raw int){}`, `package p;func persist(raw string)`, source + `func persist(raw string){}`, `package p;type T struct{};func(T)persist(raw string){}`, `package p;func persist[T any](raw string){}`} {
		if _, e := NewBoundTool([]byte(s), "persist", "raw"); e == nil {
			t.Fatal("unsupported binding accepted", s)
		}
	}
}
func TestStrictProtocolAndCanceledTool(t *testing.T) {
	b := bound(t)
	id := b.Binding().ID
	for _, args := range []string{`null`, `{}`, `{"binding_id":"` + id + `","expression":null}`, `{"binding_id":"` + id + `","expression":1}`, `{"binding_id":"` + id + `","expression":"raw","expression":"raw"}`, `{"binding_id":"` + id + `","expression":"raw","approved":true}`, proposal(t, b, "raw") + ` {}`, `{"binding_id":"wrong","expression":"raw"}`} {
		if _, e := b.InvokableRun(context.Background(), args); e == nil {
			t.Fatal("invalid protocol accepted", args)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := b.InvokableRun(ctx, proposal(t, b, "raw")); e != context.Canceled {
		t.Fatal(e)
	}
}
func TestFourConcurrentCallsHaveNoMutableSharedProofState(t *testing.T) {
	b := bound(t)
	args := proposal(t, b, `strings.TrimSpace(raw)`)
	var wg sync.WaitGroup
	results := make([]string, 4)
	errors := make([]error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); results[i], errors[i] = b.InvokableRun(context.Background(), args) }(i)
	}
	wg.Wait()
	for i := range results {
		if errors[i] != nil || results[i] != results[0] {
			t.Fatal(results, errors)
		}
	}
}
