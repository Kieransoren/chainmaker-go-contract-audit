package audit

import (
	"fmt"
	"strings"
	"testing"
)

func TestV207GeneratedSDKOutcomeControlsFollowActualAliasesHelpersAndMethods(t *testing.T) {
	// These generated variations extend the tool grammar, not an independent
	// unknown-contract audit dataset. All outcomes stay conditional on source.
	for i := 0; i < 24; i++ {
		helper := fmt.Sprintf("writeReceipt%d", i)
		alias := fmt.Sprintf("cm%d", i)
		method := "PutState"
		source := strings.ReplaceAll(adviceSource206, "writeValue", helper)
		source = strings.ReplaceAll(source, `"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"`, alias+` "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"`)
		source = strings.ReplaceAll(source, "sdk.", alias+".")
		if i%2 == 1 {
			source = strings.ReplaceAll(source, alias+`.Instance.PutState("vault","value",value)`, alias+`.Instance.PutStateFromKey("vault/value",value)`)
			method = "PutStateFromKey"
		}
		old, _ := adviceFixture206(t)
		for j := range old.Manifest.Files {
			if old.Manifest.Files[j].Path == "main.go" {
				old.Manifest.Files[j].Data = []byte(source)
				old.Manifest.Files[j].SHA256 = Hash([]byte(source))
				old.Manifest.Files[j].Size = len(source)
			}
		}
		s := currentSnapshot207(t, old)
		facts := factsFor(s)
		if len(facts.Numeric) != 1 {
			t.Fatal("generated source shape")
		}
		f := Finding{Category: "CM-G05", Evidence: facts.Numeric[0].Evidence, Reason: "越界输入被写入并返回。", Suggestion: "先检查原始值范围并保留错误传播。"}
		for _, tc := range []struct {
			text string
			good bool
		}{
			{helper + "返回nil错误。", true}, {method + " 返回 error == nil。", true}, {alias + ".Instance." + method + "返回nil。", true}, {"该SDK写调用返回nil错误。", true},
			{helper + "返回非nil错误。", false}, {"unusedReceipt返回nil。", false}, {"fake.Instance." + method + "返回nil。", false}, {"可能" + method + "返回nil。", false},
		} {
			f.Preconditions = tc.text
			w := numericSDKEffectWitnesses206(s, f, "")
			if (len(w) == 0) != tc.good {
				t.Fatalf("source variant%d wrong outcome: %s %s", i, tc.text, JSON(w))
			}
			for _, b := range sdkOutcomeBindings207(s, f) {
				if b.SourceDigest != s.Digest || b.Quote != f.Preconditions[b.Start:b.End] {
					t.Fatal("generated outcome provenance mismatch")
				}
			}
		}
	}
}
