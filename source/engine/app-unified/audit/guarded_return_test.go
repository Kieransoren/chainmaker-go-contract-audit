package audit

import (
	"strings"
	"testing"
)

func TestGuardedErrorReturnSourceBinding(t *testing.T) {
	const sdkImport = "chainmaker.org/chainmaker/contract-sdk-go/v2"
	const head = "package main\nimport (h \"example/a/helper\"; s \"" + sdkImport + "/sdk\"; pb \"" + sdkImport + "/pb/protogo\"; \"encoding/json\")\n"
	const helperHead = "package helper\nimport (s \"" + sdkImport + "/sdk\"; pb \"" + sdkImport + "/pb/protogo\")\n"
	const direct = "func Save() pb.Response { if err := s.Instance.PutState(\"a\",\"b\",\"c\"); err != nil { return h.Make() }; return s.Success(nil) }"
	const helper = "func Make() pb.Response { return s.Error(\"failure\") }"
	ref := &PackageSDKInterface{Methods: map[string]string{"PutState": "PutState(key, field, value string) error", "Origin": "Origin() (string, error)"}}
	for _, tc := range []struct {
		name, caller, callee string
		sdk                  *PackageSDKInterface
		want                 string
		exits                int
	}{
		{"direct", direct, helper, ref, "chainmaker.sdk.PutState", 1},
		{"returned pointer", "func Save() *pb.Response { v, err := s.Instance.Origin(); if err != nil { r := h.Make(); return &r }; _ = v; return nil }", helper, ref, "chainmaker.sdk.Origin", 1},
		{"marshal alias", "func Save() pb.Response { _, err := json.Marshal(1); if err != nil { return h.Make() }; return s.Success(nil) }", helper, ref, "encoding/json.Marshal", 1},
		{"two error exits", direct, "func Make() pb.Response { if something() { return s.Error(\"a\") }; return s.Error(\"b\") }\nfunc something() bool { return true }", ref, "chainmaker.sdk.PutState", 2},
		{"no pinned SDK", direct, helper, nil, "", 0},
		{"helper also returns success", direct, "func Make() pb.Response { if true { return s.Error(\"a\") }; return s.Success(nil) }", ref, "", 0},
		{"local sdk shadow", direct, "func Make() pb.Response { s := other{}; return s.Error(\"a\") }\ntype other struct{}\nfunc(other) Error(string) pb.Response { return pb.Response{} }", ref, "", 0},
		{"named result", direct, "func Make() (out pb.Response) { return s.Error(\"a\") }", ref, "", 0},
		{"defer in helper", direct, "func Make() pb.Response { defer func(){}(); return s.Error(\"a\") }", ref, "", 0},
		{"missing guard", "func Save() pb.Response { s.Instance.PutState(\"a\",\"b\",\"c\"); return h.Make() }", helper, ref, "", 0},
		{"overwritten error", "func Save() pb.Response { err := s.Instance.PutState(\"a\",\"b\",\"c\"); err = nil; if err != nil { return h.Make() }; return s.Success(nil) }", helper, ref, "", 0},
		{"wrong object", "func Save(other error) pb.Response { err := s.Instance.PutState(\"a\",\"b\",\"c\"); if other != nil { return h.Make() }; _ = err; return s.Success(nil) }", helper, ref, "", 0},
		{"failure response discarded", "func Save() pb.Response { if err := s.Instance.PutState(\"a\",\"b\",\"c\"); err != nil { _ = h.Make(); return s.Success(nil) }; return s.Success(nil) }", helper, ref, "", 0},
		{"shadowed nil", "var nil error\n" + direct, helper, ref, "", 0},
		{"unbound response", direct, "func Make() interface{} { return s.Error(\"a\") }", ref, "", 0},
		{"sibling successful write", "func Save() pb.Response { s.Instance.PutState(\"unrelated\",\"k\",\"v\"); if err := s.Instance.PutState(\"a\",\"b\",\"c\"); err != nil { return h.Make() }; return s.Success(nil) }", helper, ref, "chainmaker.sdk.PutState", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkg := parsePackageSyntax([]File{{Path: "main.go", Data: []byte(head + tc.caller)}})
			target := parsePackageSyntax([]File{{Path: "helper/response.go", Data: []byte(helperHead + tc.callee)}})
			bindings, _ := localCallBindings("example/a", pkg, map[string]packageSyntax{"helper": target}, tc.sdk)
			if len(bindings) != 1 || bindings[0].Target != "Make" {
				t.Fatal("ordinary helper binding missing", bindings)
			}
			got := bindings[0].ErrorReturn
			if tc.want == "" {
				if got != nil {
					t.Fatalf("unexpected checked error: %+v", got)
				}
				return
			}
			if got == nil || got.Operation != tc.want || len(got.HelperExits) != tc.exits || got.OperationLine != 3 || got.GuardLine != 3 || got.ReturnLine != 3 {
				t.Fatalf("wrong error return: %+v", got)
			}
			for _, line := range got.HelperExits {
				if line != 3 {
					t.Fatal("unbound helper exit", line)
				}
			}
			input := map[string]interface{}{"files": "original"}
			prompt, body := addLocalPackageContext(Snapshot{localCallUses: bindings}, "read", input, 30000)
			if !strings.Contains(prompt, localErrorReturnPrompt) || !strings.Contains(string(JSON(body)), "checked_error_return") || len(input) != 1 {
				t.Fatal("missing prompt or mutated input")
			}
		})
	}
}
