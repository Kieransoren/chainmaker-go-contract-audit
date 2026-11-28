package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func schemaFixture199(t *testing.T, mod string) Snapshot {
	t.Helper()
	dir := t.TempDir()
	if e := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package p\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if mod != "" {
		if e := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0600); e != nil {
			t.Fatal(e)
		}
	}
	s, e := SnapshotDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	return s
}

const schemaModule199 = "module fixture\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n"

func TestV199WarmEmbeddedSDKReferenceAllocationBudget(t *testing.T) {
	s := schemaFixture199(t, schemaModule199)
	_ = sdkReference(s)
	allocs := testing.AllocsPerRun(20, func() {
		if len(sdkReference(s).Methods) == 0 {
			t.Fatal("SDK methods disappeared")
		}
	})
	// A wide structural budget versus198's measured1749 allocations/call;
	// never assert a hardware-dependent ns/op target in a correctness test.
	if allocs > 400 {
		t.Fatalf("warm immutable SDK reference allocation budget exceeded: %.0f >400", allocs)
	}
}

func TestV199SDKReferenceCallerMapsCannotPoisonOtherCalls(t *testing.T) {
	s := schemaFixture199(t, schemaModule199)
	expected := sdkReference(s)
	before := string(JSON(expected))
	mutated := sdkReference(s)
	mutated.Methods["PutStateFromKey"] = "poison"
	mutated.Methods["InventedMethod"] = "poison"
	delete(mutated.Methods, "GetStateFromKey")
	if string(JSON(sdkReference(s))) != before || string(JSON(expected)) != before {
		t.Fatal("caller changed the fixed SDK schema or another returned map")
	}
}

func TestV199SDKDeclarationIsRecheckedForEverySnapshot(t *testing.T) {
	valid := schemaFixture199(t, schemaModule199)
	original := sdkReference(valid)
	for _, c := range []struct {
		name, mod, status string
		verified          bool
	}{
		{"undeclared", "", "REFERENCE_ONLY_UNDECLARED_SDK", true},
		{"declared", schemaModule199, "DECLARED_VERSION_MATCH", true},
		{"other_version", "module fixture\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v9.9.9\n", "DECLARED_VERSION_NOT_AVAILABLE", false},
		{"replacement", schemaModule199 + "replace chainmaker.org/chainmaker/contract-sdk-go/v2 => ../replacement\n", "SDK_REPLACEMENT_NOT_VERIFIED", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ref := sdkReference(schemaFixture199(t, c.mod))
			if ref.Status != c.status {
				t.Fatal("snapshot status leaked", ref)
			}
			if c.verified {
				if ref.InterfaceSHA != original.InterfaceSHA || string(JSON(ref.Methods)) != string(JSON(original.Methods)) {
					t.Fatal("fixed schema signatures/digest differ")
				}
			} else if ref.InterfaceSHA != "" || len(ref.Methods) != 0 {
				t.Fatal("unavailable/replaced SDK inherited verified methods")
			}
			if string(JSON(sdkReference(valid))) != string(JSON(original)) {
				t.Fatal("snapshot declaration poisoned another source")
			}
		})
	}
}

func TestV199ConcurrentSDKReferencesHaveIndependentMaps(t *testing.T) {
	s := schemaFixture199(t, schemaModule199)
	expected := string(JSON(sdkReference(s)))
	var wait sync.WaitGroup
	for i := 0; i < 32; i++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			ref := sdkReference(s)
			ref.Methods[fmt.Sprintf("synthetic_%d", index)] = "local-only"
			delete(ref.Methods, "PutStateFromKey")
		}(i)
	}
	wait.Wait()
	if string(JSON(sdkReference(s))) != expected {
		t.Fatal("concurrent caller mutation contaminated schema")
	}
}
