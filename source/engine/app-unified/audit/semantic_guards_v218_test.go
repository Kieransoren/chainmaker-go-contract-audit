package audit

import (
	"strings"
	"sync"
	"testing"
)

const numericSource218 = `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"strconv")
func parseQuantity(raw string)(uint64,error){return strconv.ParseUint(raw,10,64)}
func commit(raw string)protogo.Response{n,e:=parseQuantity(raw);if e!=nil{return sdk.Error(e.Error())};q:=uint8(n);if q<9||q>180{return sdk.Error("range")};value:=strconv.FormatUint(uint64(q),10);if e:=sdk.Instance.PutState("ledger","v",value);e!=nil{return sdk.Error(e.Error())};return sdk.Success([]byte(value))}
`
const readSource218 = `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"log")
func persist(raw string)error{return sdk.Instance.PutStateByte("ledger","v",[]byte(raw))}
func commit(raw string)protogo.Response{if e:=persist(raw);e!=nil{log.Print(e)};value,e:=sdk.Instance.GetStateByte("ledger","v");if e!=nil{return sdk.Error(e.Error())};return sdk.Success(value)}
`
const historySource218 = `package p
var history=map[string]string{}
func materialize(raw string)string{previous:=history["v"];history["v"]=raw;return raw+"|"+previous}
`

func semanticFixture218(t *testing.T, source, quote, category string) (Snapshot, Finding) {
	t.Helper()
	s := flowSnapshot211(t, map[string]string{"main.go": source})
	s.semanticGuards218 = true
	s.runtimeAssertions214 = true
	s.runtimePolarity215 = true
	s.sourceDependencies216 = true
	s.sourceFixes217 = true
	return s, flowFinding211(t, s, "main.go", quote, category)
}
func hasGuard218(w []SemanticGuardWitness218, check string) bool {
	for _, v := range w {
		if v.Check == check {
			return true
		}
	}
	return false
}
func TestV218SDKTerminalBinding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		read   bool
		change func(string) string
		want   bool
	}{
		{"numeric helper prefix", false, func(s string) string { return s }, true},
		{"two same-method calls", false, func(s string) string {
			return strings.Replace(s, `n,e:=parseQuantity(raw);`, `if err:=sdk.Instance.PutState("other","v",raw);err!=nil{return sdk.Error(err.Error())};n,e:=parseQuantity(raw);`, 1)
		}, false},
		{"same-method helper call", false, func(s string) string {
			return strings.Replace(s, `return strconv.ParseUint(raw,10,64)`, `sdk.Instance.PutState("other","v",raw);return strconv.ParseUint(raw,10,64)`, 1)
		}, false},
		{"renamed alias", false, func(s string) string {
			return strings.ReplaceAll(strings.Replace(s, `"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"`, `ledger "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"`, 1), "sdk.", "ledger.")
		}, true},
		{"wrong sdk import", false, func(s string) string {
			return strings.ReplaceAll(s, "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk", "example.test/sdk")
		}, false},
		{"changed error guard", false, func(s string) string {
			return strings.Replace(s, `e!=nil{return sdk.Error(e.Error())};return sdk.Success`, `e==nil{return sdk.Error(e.Error())};return sdk.Success`, 1)
		}, false},
		{"wrong error returned", false, func(s string) string {
			return strings.Replace(s, `e!=nil{return sdk.Error(e.Error())};return sdk.Success`, `e!=nil{return sdk.Error("other")};return sdk.Success`, 1)
		}, false},
		{"wrong returned value", false, func(s string) string {
			return strings.Replace(s, `sdk.Success([]byte(value))`, `sdk.Success([]byte(raw))`, 1)
		}, false},
		{"SDK shadow", false, func(s string) string {
			return strings.Replace(s, `value:=strconv.FormatUint`, `sdk:=struct{Instance struct{PutState func(string,string,string)error}}{};value:=strconv.FormatUint`, 1)
		}, false},
		{"read byte guard", true, func(s string) string { return s }, true},
		{"read wrong error", true, func(s string) string {
			return strings.Replace(s, `if e!=nil{return sdk.Error(e.Error())}`, `if e==nil{return sdk.Error(e.Error())}`, 1)
		}, false},
		{"read ignored error", true, func(s string) string { return strings.Replace(s, `if e!=nil{return sdk.Error(e.Error())};`, "", 1) }, false},
		{"read mutated result", true, func(s string) string {
			return strings.Replace(s, `return sdk.Success(value)`, `value=[]byte(raw);return sdk.Success(value)`, 1)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text, quote, cat := numericSource218, `q:=uint8(n)`, "CM-G05"
			if tc.read {
				text, quote, cat = readSource218, `persist(raw)`, "CM-G04"
			}
			s, f := semanticFixture218(t, tc.change(text), quote, cat)
			p := sdkGuardProof218(s, f, tc.read)
			if (p != nil) != tc.want {
				t.Fatalf("proof wanted%v got%v", tc.want, p)
			}
			if p != nil {
				if p.SDKStatus != "REFERENCE_ONLY_UNDECLARED_SDK" || !strings.Contains(p.Scope, "necessity") {
					t.Fatal("scope/version")
				}
				for _, e := range []Evidence{p.FunctionEvidence, p.Call, p.Guard, p.Success} {
					if ValidateEvidence(s, e) != nil {
						t.Fatal("source pin")
					}
				}
			}
		})
	}
}

func TestV218ByteWriteStringReadAndOwnedReturns(t *testing.T) {
	for _, tc := range []struct {
		source, quote, category, condition string
		read                               bool
	}{
		{`package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func commit(raw string)protogo.Response{if e:=sdk.Instance.PutStateByte("ledger","v",[]byte(raw));e!=nil{return sdk.Error(e.Error())};return sdk.Success([]byte(raw))}`, `PutStateByte`, "CM-G05", `sdk.Instance.PutStateByte("ledger","v",[]byte(raw)) 返回 nil 错误。`, false},
		{`package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func commit(raw string)protogo.Response{value,e:=sdk.Instance.GetState("ledger","v");if e!=nil{return sdk.Error(e.Error())};return sdk.Success([]byte(value))}`, `GetState`, "CM-G04", `sdk.Instance.GetState("ledger","v") 返回 nil 错误（或返回旧值）。`, true},
	} {
		t.Run(tc.category, func(t *testing.T) {
			s, f := semanticFixture218(t, tc.source, tc.quote, tc.category)
			p := sdkGuardProof218(s, f, tc.read)
			if p == nil {
				t.Fatal("canonical overload unsupported")
			}
			f.Reason = "entry 被写入并返回。"
			f.Preconditions = tc.condition
			w := semanticGuardWitnesses218(s, f, "")
			if tc.read != hasGuard218(w, "SOURCE_READ_VALUE_NOT_NIL_ERROR") {
				t.Fatal("overload condition", w)
			}
			if !tc.read && len(w) != 0 {
				t.Fatal("correct byte-write condition rejected", w)
			}
			p.Call.Quote = "changed"
			again := sdkGuardProof218(s, f, tc.read)
			if again == nil || again.Call.Quote == "changed" {
				t.Fatal("mutable proof reused")
			}
			s.semanticGuards218 = false
			if len(semanticGuardWitnesses218(s, f, "")) != 0 {
				t.Fatal("new fields leaked into old policy")
			}
		})
	}
}
func TestV218NumericSDKConditions(t *testing.T) {
	for _, tc := range []struct {
		text string
		bad  bool
	}{
		{"解析成功且范围通过。", true}, {"PutState成功。", false}, {`sdk.Instance.PutState("ledger","v",value) 返回 nil 错误。`, false},
		{`sdk.Instance.PutState("other","v",value) 返回 nil 错误。`, true}, {`other.Instance.PutState("ledger","v",value) 返回 nil 错误。`, true},
		{`sdk.Instance.PutState("ledger","v",raw) 返回 nil 错误。`, true}, {`不要求 PutState成功。`, true},
		{`“PutState成功”缺少部署证据。`, true}, {`fmt.Sprintf("PutState成功") 返回 nil 错误。`, true},
	} {
		t.Run(tc.text, func(t *testing.T) {
			s, f := semanticFixture218(t, numericSource218, `q:=uint8(n)`, "CM-G05")
			f.Reason = "范围通过，entry 被写入并返回。"
			f.Preconditions = tc.text
			w := semanticGuardWitnesses218(s, f, "")
			if hasGuard218(w, "SOURCE_GUARDED_WRITE_SUCCESS_UNSPECIFIED") != tc.bad {
				t.Fatalf("bad%v got%+v", tc.bad, w)
			}
		})
	}
}
func TestV218ReadConditionPolarity(t *testing.T) {
	for _, tc := range []struct {
		text string
		bad  bool
	}{
		{`GetStateByte 返回 nil 错误（或返回旧值）。`, true}, {`GetStateByte 成功返回（或返回旧值）。`, true},
		{`若 GetStateByte 成功返回（或返回旧值），则成功响应。`, true},
		{`sdk.Instance.GetStateByte("ledger","v") 成功返回（或返回旧值）。`, true},
		{`GetStateByte 返回旧值且 error==nil。`, false}, {`GetStateByte 成功返回旧值。`, false},
		{`“GetStateByte 成功返回（或返回旧值）”的断言缺少源码证据。`, false},
		{`不能认定 GetStateByte 成功返回（或返回旧值）。`, false},
		{`不应把 GetStateByte 成功返回（或返回旧值）作为充分条件。`, false},
		{`other.Instance.GetStateByte 成功返回（或返回旧值）。`, false},
		{`sdk.Instance.GetStateByte("other","v") 成功返回（或返回旧值）。`, false},
		{`fmt.Sprintf("GetStateByte成功返回（或返回旧值）") 返回 nil 错误。`, false},
	} {
		t.Run(tc.text, func(t *testing.T) {
			s, f := semanticFixture218(t, readSource218, `persist(raw)`, "CM-G04")
			f.Preconditions = tc.text
			w := semanticGuardWitnesses218(s, f, "")
			if hasGuard218(w, "SOURCE_READ_VALUE_NOT_NIL_ERROR") != tc.bad {
				t.Fatalf("bad%v got%+v", tc.bad, w)
			}
		})
	}
}
func TestV218RuntimeAndHistoryPolarity(t *testing.T) {
	for _, tc := range []struct {
		text, check string
		bad         bool
	}{
		{"包级状态不受交易回滚约束。", "SOURCE_MEMORY_ROLLBACK_UNPROVEN", true},
		{"该包级状态既不是链状态，也不受交易回滚约束。", "SOURCE_MEMORY_ROLLBACK_UNPROVEN", true},
		{"假设包级状态不受交易回滚约束。", "SOURCE_MEMORY_ROLLBACK_UNPROVEN", false},
		{"不能认定包级状态不受交易回滚约束。", "SOURCE_MEMORY_ROLLBACK_UNPROVEN", false},
		{"“包级状态不受交易回滚约束”的断言缺少部署证据。", "SOURCE_MEMORY_ROLLBACK_UNPROVEN", false},
		{"日志字符串为“包级状态不受交易回滚约束”。", "SOURCE_MEMORY_ROLLBACK_UNPROVEN", false},
		{"返回值包含历史前缀。", "SOURCE_HISTORY_COMPONENT_POSITION_MISMATCH", true},
		{"返回值包含历史后缀。", "SOURCE_HISTORY_COMPONENT_POSITION_MISMATCH", false},
		{"假设历史值非空，返回值包含历史前缀。", "SOURCE_HISTORY_COMPONENT_POSITION_MISMATCH", true},
		{"“历史前缀”的说法缺少源码证据。", "SOURCE_HISTORY_COMPONENT_POSITION_MISMATCH", false},
		{"修改后可改为历史前缀。", "SOURCE_HISTORY_COMPONENT_POSITION_MISMATCH", false},
	} {
		t.Run(tc.text, func(t *testing.T) {
			s, f := semanticFixture218(t, historySource218, `previous:=history["v"]`, "CM-G03")
			f.Reason = tc.text
			w := semanticGuardWitnesses218(s, f, "")
			if hasGuard218(w, tc.check) != tc.bad {
				t.Fatalf("bad%v got%+v", tc.bad, w)
			}
		})
	}
}
func TestV218HistoryBindingAndTamper(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   func(string) string
		position string
	}{
		{"suffix", func(s string) string { return s }, "后缀"}, {"prefix", func(s string) string { return strings.Replace(s, `raw+"|"+previous`, `previous+"|"+raw`, 1) }, "前缀"},
		{"rename", func(s string) string {
			return strings.ReplaceAll(strings.ReplaceAll(s, "history", "archive"), "previous", "oldValue")
		}, "后缀"},
		{"read changed key", func(s string) string { return strings.Replace(s, `history["v"];`, `history["other"];`, 1) }, ""},
		{"read after overwrite", func(s string) string {
			return strings.Replace(s, `previous:=history["v"];history["v"]=raw`, `history["v"]=raw;previous:=history["v"]`, 1)
		}, ""},
		{"local shadow", func(s string) string {
			return strings.Replace(s, `previous:=history["v"]`, `history:=map[string]string{};previous:=history["v"]`, 1)
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := semanticFixture218(t, tc.change(historySource218), "func materialize", "CM-G03")
			p := historyPositionProof218(s, f)
			if tc.position == "" {
				if p != nil {
					t.Fatal("unsupported proof")
				}
				return
			}
			if p == nil || p.Position != tc.position || p.SourceValue == p.ReorderedValue {
				t.Fatal("position/countermodel", p)
			}
			s.Manifest.Files[0].Data = append(append([]byte{}, s.Manifest.Files[0].Data...), '\n')
			s.Manifest.Files[0].SHA256 = Hash(s.Manifest.Files[0].Data)
			if historyPositionProof218(s, f) != nil {
				t.Fatal("changed manifest reused old digest")
			}
		})
	}
}
func TestV218FourWorkerSemanticProofIsolation(t *testing.T) {
	s, f := semanticFixture218(t, numericSource218, `q:=uint8(n)`, "CM-G05")
	f.Reason = "entry 被写入并返回。"
	f.Preconditions = "解析与范围检查通过。"
	var group sync.WaitGroup
	for i := 0; i < 4; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for j := 0; j < 20; j++ {
				w := semanticGuardWitnesses218(s, f, "")
				if len(w) != 1 || w[0].SDKGuard == nil {
					t.Error("missing source proof")
					return
				}
				w[0].SDKGuard.Call.Quote = "changed"
			}
		}()
	}
	group.Wait()
	if p := sdkGuardProof218(s, f, false); p == nil || p.Call.Quote == "changed" {
		t.Fatal("shared mutable proof")
	}
}
