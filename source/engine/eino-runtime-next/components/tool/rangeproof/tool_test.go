package rangeproof

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

func TestBoundEinoToolRejectsArgumentRebindingAndCancellation(t *testing.T) {
	tool, err := NewBoundTool([]byte(source), "persist", 1, 90)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`{"expression":"parsed<1||parsed>90","reject_when_true":false,"min":0}`, `{"expression":"parsed<1","expression":"parsed>90","reject_when_true":true}`, `{"expression":"parsed<1"}`, `{"expression":"parsed<1","reject_when_true":null}`, `{"expression":"parsed<1","reject_when_true":true} {}`, `[]`} {
		if _, err := tool.InvokableRun(context.Background(), raw); err == nil {
			t.Fatal("invalid tool args accepted", raw)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := tool.InvokableRun(ctx, `{}`); err != context.Canceled {
		t.Fatal(err)
	}
	if _, err := tool.Info(ctx); err != context.Canceled {
		t.Fatal(err)
	}
	raw, err := tool.InvokableRun(context.Background(), `{"expression":"parsed<1||parsed>90","reject_when_true":false}`)
	var out ToolOutput
	if err != nil || json.Unmarshal([]byte(raw), &out) != nil || out.Proof.Status != "COUNTEREXAMPLE" {
		t.Fatal(raw, err)
	}
}
func TestBoundToolHasIndependentConcurrentOutputs(t *testing.T) {
	tool, err := NewBoundTool([]byte(source), "persist", 1, 90)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				raw, e := tool.InvokableRun(context.Background(), `{"expression":"parsed<1||parsed>90","reject_when_true":true}`)
				if e != nil || !strings.Contains(raw, "EQUIVALENT_IN_BOUND_DOMAIN") {
					t.Error(raw, e)
					return
				}
			}
		}()
	}
	wg.Wait()
}
func TestBoundToolRefusesAmbiguousImportAliases(t *testing.T) {
	bad := strings.Replace(source, `"strconv";`, `"strconv";strconv "example.invalid/fake";`, 1)
	if _, err := NewBoundTool([]byte(bad), "persist", 1, 90); err == nil {
		t.Fatal("ambiguous import alias accepted")
	}
}
