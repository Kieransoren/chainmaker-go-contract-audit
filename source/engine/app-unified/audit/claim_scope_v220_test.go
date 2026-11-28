package audit

import (
	"strconv"
	"strings"
	"sync"
	"testing"
)

func numericScopeFixture220(t *testing.T, source string) (Snapshot, Finding) {
	t.Helper()
	s, f := semanticFixture218(t, source, `q:=`, "CM-G05")
	s.claimComposition219, s.claimScope220 = true, true
	s.Policy.Numeric = map[string]Range{"q": {Min: 9, Max: 180}}
	return s, f
}

func TestV220ModularUniversalClaimScope(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		bad        bool
	}{
		{"universal original", "任何 n 满足 n mod 256 落在 [9,180] 的输入都会绕过声明的上界检查。", true},
		{"sufficient only", "解析值 n 只要 n mod 256 落在 [9,180] 内，都被接受，绕过了声明的上界180。", true},
		{"ascii residue", "所有 n%256 ∈ [9,180] 的输入都能绕过范围检查。", true},
		{"scope before modulo", "任何 n>180 且 n mod 256 落在 [9,180] 的输入都会绕过声明的上界检查。", false},
		{"scope after modulo", "任何 n mod 256 落在 [9,180] 且 n>180 的输入都会绕过声明的上界检查。", false},
		{"explicit original outside", "任何 n 超出 [9,180] 且 n mod 256 落在 [9,180] 的输入都会绕过声明的上界检查。", false},
		{"explicit possibility", "任何 n mod 256 落在 [9,180] 的输入可能绕过声明的上界检查。", false},
		{"denied bypass", "任何 n mod 256 落在 [9,180] 的输入不能绕过声明的上界检查。", false},
		{"quoted criticism", "原说法“任何 n mod 256 落在 [9,180] 的输入都会绕过声明的上界检查”是错误的。", false},
		{"later real assertion", "原说法“任何 n mod 256 落在 [9,180] 的输入都会绕过声明的上界检查”是错误的。任何 n mod 256 落在 [9,180] 的输入都会绕过声明的上界检查。", true},
		{"neighbor examples no qualification", "任何 n mod 256 落在 [9,180] 的输入都会绕过声明的上界检查。例如265、436都大于180。", true},
		{"denied original condition", "任何无需 n>180 且 n mod 256 落在 [9,180] 的输入都会绕过声明的上界检查。", true},
		{"other variable qualification", "任何 q>180 且 n mod 256 落在 [9,180] 的输入都会绕过声明的上界检查。", true},
		{"other modulus outside finite grammar", "任何 n mod 65536 落在 [9,180] 的输入都会绕过声明的上界检查。", false},
		{"different interval outside finite grammar", "任何 n mod 256 落在 [1,180] 的输入都会绕过声明的上界检查。", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := numericScopeFixture220(t, numericSource218)
			f.Reason = tc.text
			w := modularScopeWitnesses220(s, f, "")
			if (len(w) > 0) != tc.bad {
				t.Fatalf("want guard%v got%+v", tc.bad, w)
			}
			if tc.bad {
				p := w[0].ModularScope220
				if p == nil || p.Input != "9" || p.Residue != 9 || !p.ParseSucceeds || !p.GuardsAllow || !p.BusinessAllows || p.UpperBoundBypass || p.SourceDigest != s.Digest || p.BusinessPolicyDigest != Hash(JSON(s.Policy)) {
					t.Fatal("missing exact legitimate counterexample", p)
				}
			}
		})
	}
}

func TestV220FieldsAreIndependentAndCorrectionExplicit(t *testing.T) {
	s, f := numericScopeFixture220(t, numericSource218)
	bad := "任何 n mod 256 落在 [9,180] 的输入都会绕过声明的上界检查。"
	f.Reason = bad
	f.Preconditions = "n>180 且解析成功。仅当 PutState 返回 error==nil 时才到达sdk.Success并实际写入。"
	f.Suggestion = "在uint8转换前检查原始n是否属于[9,180]，错误立即返回。"
	w := modularScopeWitnesses220(s, f, bad)
	if len(w) != 2 || w[0].Field != "reason" || w[1].Field != "basis" {
		t.Fatal("other field certified universal or missing basis", w)
	}
	c := CandidateRecord{ID: "candidate-0001", Draft: f, Basis: bad, Proposal: &ReviewDecision{Disposition: "accept", Basis: bad}}
	plan := buildRepairFieldPlan(s, c)
	seen := map[string]bool{}
	for _, x := range plan.Failures {
		if x.Check == "SOURCE_MODULAR_RESIDUE_NOT_BUSINESS_VIOLATION" {
			seen[x.Field] = true
		}
	}
	if !seen["reason"] || !seen["basis"] || !strings.Contains(strings.Join(plan.RequiredPatchFields, ","), "reason") {
		t.Fatal("failed fields not routed", plan)
	}
	if repairPatchHasRequiredFields(ReviewDecision{Disposition: "revise", Patch: &ReviewPatch{Preconditions: &f.Preconditions}}, plan) {
		t.Fatal("neighbor field repaired invalid reason")
	}
	good := "任何 n>180 且 n mod 256 落在 [9,180] 的输入都会绕过声明的上界检查。"
	f.Reason = good
	if len(modularScopeWitnesses220(s, f, good)) != 0 {
		t.Fatal("explicit original scope refused")
	}
	f.Reason = "ParseUint错误会先拒绝。仅当PutState返回nil才到达Success并实际写入。"
	if len(modularScopeWitnesses220(s, f, "")) != 0 {
		t.Fatal("conjunction treated as application necessity")
	}
	s.claimScope220 = false
	f.Reason = bad
	if len(modularScopeWitnesses220(s, f, bad)) != 0 {
		t.Fatal("legacy219 changed")
	}
}

func TestV220SourceBindingRangeAndPrefixRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(string) string
		policy Range
		want   bool
	}{
		{"original", func(v string) string { return v }, Range{9, 180}, true},
		{"no policy", func(v string) string { return v }, Range{}, false},
		{"different policy", func(v string) string { return v }, Range{8, 180}, false},
		{"parse error not checked", func(v string) string {
			return strings.Replace(v, `if e!=nil{return sdk.Error(e.Error())}`, `if e==nil{return sdk.Error(e.Error())}`, 1)
		}, Range{9, 180}, false},
		{"transformed helper input", func(v string) string {
			return strings.Replace(v, `ParseUint(raw,10,64)`, `ParseUint(raw+"0",10,64)`, 1)
		}, Range{9, 180}, false},
		{"helper side effect", func(v string) string {
			return strings.Replace(v, `return strconv.ParseUint`, `sdk.Instance.PutState("x","y",raw);return strconv.ParseUint`, 1)
		}, Range{9, 180}, false},
		{"original guard before narrowing", func(v string) string {
			return strings.Replace(v, `q:=uint8(n);if q<9||q>180{return sdk.Error("range")}`, `if n<9||n>180{return sdk.Error("range")};q:=uint8(n)`, 1)
		}, Range{9, 180}, false},
		{"narrow builtin shadow", func(v string) string { return v + "\nfunc uint8(uint64)uint64{return 9}" }, Range{9, 180}, false},
		{"wrong radix", func(v string) string { return strings.Replace(v, `raw,10,64`, `raw,16,64`, 1) }, Range{9, 180}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := numericScopeFixture220(t, tc.change(numericSource218))
			if tc.policy == (Range{}) {
				s.Policy.Numeric = nil
			} else {
				s.Policy.Numeric["q"] = tc.policy
			}
			p := modularScopeProof220(s, f)
			if (p != nil) != tc.want {
				t.Fatalf("want%v proof%+v", tc.want, p)
			}
		})
	}
	s, f := numericScopeFixture220(t, numericSource218)
	before := string(JSON(s))
	p := modularScopeProof220(s, f)
	if p == nil {
		t.Fatal("baseline proof")
	}
	copyProof := *p
	copyProof.ID = ""
	if p.ID != "ms_"+Hash(JSON(copyProof))[:32] {
		t.Fatal("proof ID not bound")
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 8; j++ {
				v := modularScopeProof220(s, f)
				if v == nil {
					t.Error("lost proof")
					return
				}
				v.References[0].Quote = "poison"
			}
		}()
	}
	wg.Wait()
	if string(JSON(s)) != before || modularScopeProof220(s, f).References[0].Quote == "poison" {
		t.Fatal("request source or references shared")
	}
	s.Manifest.Files = append([]File(nil), s.Manifest.Files...)
	s.Manifest.Files[0].Data = append(append([]byte(nil), s.Manifest.Files[0].Data...), '\n')
	if modularScopeProof220(s, f) != nil {
		t.Fatal("data tamper accepted")
	}
}

func TestV220HistoryExpressionCriticismBoundaries(t *testing.T) {
	quote := `原 preconditions 将历史值描述为“历史前缀”与源码表达式位置不符，需修正为后缀。`
	for _, tc := range []struct {
		name, text string
		bad        bool
	}{
		{"actual expression position", quote, false},
		{"source order", strings.Replace(quote, "表达式位置", "实际拼接顺序", 1), false},
		{"component position", strings.Replace(quote, "表达式位置", "成分的位置", 1), false},
		{"denied", strings.Replace(quote, "与源码", "并非与源码", 1), true},
		{"later assertion", quote + "返回值含历史前缀。", true},
		{"unquoted assertion", "返回值含历史前缀，与源码表达式位置不符。", true},
		{"different attribution", "原“历史前缀”描述。返回值含历史前缀，与源码表达式位置不符。", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := semanticFixture218(t, historySource218, `previous:=history["v"]`, "CM-G03")
			s.claimComposition219, s.claimScope220 = true, true
			f.Preconditions = "历史后缀。"
			if hasGuard218(semanticGuardWitnesses218(s, f, tc.text), "SOURCE_HISTORY_COMPONENT_POSITION_MISMATCH") != tc.bad {
				t.Fatal("criticism/assertion boundary", tc.text)
			}
		})
	}
}

func TestV220ParserWidthsDirectHelpersAndRenames(t *testing.T) {
	for _, tc := range []struct {
		name, parser, typ string
		bits              int
		hi                int64
	}{
		{"unsigned8", "ParseUint", "uint8", 8, 180},
		{"unsigned16", "ParseUint", "uint16", 16, 500},
		{"unsigned32", "ParseUint", "uint32", 32, 70000},
		{"signed8", "ParseInt", "int8", 8, 90},
		{"signed16", "ParseInt", "int16", 16, 300},
		{"signed32", "ParseInt", "int32", 32, 70000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := strings.ReplaceAll(numericSource218, "ParseUint", tc.parser)
			if tc.parser == "ParseInt" {
				text = strings.ReplaceAll(text, "(uint64,error)", "(int64,error)")
			}
			text = strings.ReplaceAll(text, "uint8(n)", tc.typ+"(n)")
			text = strings.ReplaceAll(text, "q>180", "q>"+strconv.FormatInt(tc.hi, 10))
			s, f := numericScopeFixture220(t, text)
			s.Policy.Numeric["q"] = Range{9, tc.hi}
			p := modularScopeProof220(s, f)
			if p == nil || p.NarrowBits != tc.bits || p.Parser != tc.parser || p.Input != "9" {
				t.Fatal("width/parser", p)
			}
			f.Reason = "任何 n mod " + strconv.FormatUint(p.Modulus, 10) + " 落在 [9," + strconv.FormatInt(tc.hi, 10) + "] 的输入都会绕过声明的上界检查。"
			if len(modularScopeWitnesses220(s, f, "")) != 1 {
				t.Fatal("width-specific universal not caught")
			}
		})
	}
	text := strings.Replace(numericSource218, "n,e:=parseQuantity(raw)", "n,e:=strconv.ParseUint(raw,10,64)", 1)
	s, f := numericScopeFixture220(t, text)
	if modularScopeProof220(s, f) == nil {
		t.Fatal("direct parser")
	}
	text = strings.ReplaceAll(numericSource218, "n,", "original,")
	text = strings.ReplaceAll(text, "uint8(n)", "uint8(original)")
	s, f = numericScopeFixture220(t, text)
	p := modularScopeProof220(s, f)
	if p == nil || p.Original != "original" {
		t.Fatal("renamed source", p)
	}
}
