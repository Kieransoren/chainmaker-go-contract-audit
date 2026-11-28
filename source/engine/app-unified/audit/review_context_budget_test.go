package audit

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestReviewContextBudgetControls(t *testing.T) {
	row := sourceFixtures242(t)[0]
	s := session242(t, filepath.Join("testdata/v242/cases", row.ID), false).source
	fn, ok := sourceOwner242(s, row.Finding)
	if !ok {
		t.Fatal("source owner")
	}
	evidence := fn.unit.evidence(fn.decl)
	files := []map[string]string{}
	for _, f := range s.Manifest.Files { if strings.HasSuffix(f.Path,".go") { files=append(files,map[string]string{"path":f.Path,"source":string(f.Data)}) } }
	makeInput := func() map[string]interface{} {
		return map[string]interface{}{
			"files": files, "business_policy": s.Policy, "sdk_reference": sdkReference(s),
			"source_facts": map[string]interface{}{"repeated": []Evidence{evidence, evidence, evidence}, "max": json.Number("9223372036854775807"), "min": json.Number("-9223372036854775808")},
			"candidates":   []map[string]interface{}{},
		}
	}
	input := makeInput()
	_, before, _ := genericHelperInputR06(input)
	t.Run("under-limit-unchanged", func(t *testing.T) {
		p, out, tr := prepareReviewContext(s, "short", input)
		_, raw, _ := genericHelperInputR06(out)
		if tr != nil || p != "short" || Hash(raw) != Hash(before) {
			t.Fatal("changed under-limit input")
		}
	})
	prompt := strings.Repeat("p", 48001-len(before))
	t.Run("exact-roundtrip-and-idempotence", func(t *testing.T) {
		p, out, tr := prepareReviewContext(s, prompt, input)
		_, raw, _ := genericHelperInputR06(input)
		if tr == nil || tr.OriginalSHA != Hash(before) || tr.ExpandedSHA != tr.OriginalSHA || Hash(raw) != Hash(before) || tr.AfterBytes >= tr.BeforeBytes {
			t.Fatal("not lossless", tr)
		}
		for _, k := range []string{"files", "business_policy", "sdk_reference"} {
			if Hash(JSON(input[k])) != Hash(JSON(out[k])) {
				t.Fatal("protected field changed", k)
			}
		}
		again, next, tr2 := prepareReviewContext(s, p, out)
		if tr2 != nil || again != p || Hash(JSON(next)) != Hash(JSON(out)) {
			t.Fatal("not idempotent")
		}
	})
	t.Run("unresolvable-reference-keeps-original", func(t *testing.T) {
		bad := makeInput()
		bad["source_facts"].(map[string]interface{})["extra"] = map[string]interface{}{"evidence_ref242": "missing"}
		_, original, _ := genericHelperInputR06(bad)
		p, out, tr := prepareReviewContext(s, prompt, bad)
		_, after, _ := genericHelperInputR06(out)
		if tr != nil || p != prompt || Hash(after) != Hash(original) {
			t.Fatal("unresolved input was compacted")
		}
	})
	t.Run("still-over-limit-is-refused-with-zero-usage", func(t *testing.T) {
		p, out, _ := prepareReviewContext(s, strings.Repeat("p", 50000), input)
		c := qualityTestConfig()
		c.InputByteLimit = 48000
		usage, e := callQualityJSON(context.Background(), c, p, out, &ModelOutput{})
		if e == nil || e.Error() != "MODEL_CONTEXT_LIMIT_COMPLETE_SOURCE_NOT_SENT" || usage.Requests != 0 || !usage.CostKnownUSD {
			t.Fatal("cap bypass", usage, e)
		}
	})
}
