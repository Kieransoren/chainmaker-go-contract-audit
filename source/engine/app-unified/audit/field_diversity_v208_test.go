package audit

import (
	"fmt"
	"strings"
	"testing"
)

func TestV208GeneratedNarrativesKeepSourceAndOccurrenceBinding(t *testing.T) {
	for i := 0; i < 24; i++ {
		global := fmt.Sprintf("priorReceipt%d", i)
		parameter := fmt.Sprintf("entry%d", i)
		s, f := orderFixture208(t, global, parameter)
		for _, tc := range []struct {
			text string
			bad  bool
		}{
			{"读取" + global + "后写入账本，随后用本次输入覆盖该变量。", true},
			{"读取" + global + "后写入账本，随后把" + parameter + "写回" + global + "。", true},
			{"先用" + parameter + "覆盖" + global + "，随后写入账本。", false},
			{"不能说读取" + global + "后写入账本，随后用本次输入覆盖该变量。", false},
			{"读取" + global + "后写诊断日志，随后用本次输入覆盖该变量。", false},
			{"写入账本，随后用本次输入覆盖该变量。", false},
		} {
			f.Reason = tc.text
			w := sourceOrderWitnesses208(s, f, "")
			if (len(w) > 0) != tc.bad {
				t.Fatalf("variant%d: %s %s", i, tc.text, JSON(w))
			}
			for _, v := range w {
				if v.Claim != tc.text[v.Start:v.End] || !strings.Contains(v.Earlier.Evidence.Quote, global) {
					t.Fatal("source/text provenance lost")
				}
			}
		}
	}
}
