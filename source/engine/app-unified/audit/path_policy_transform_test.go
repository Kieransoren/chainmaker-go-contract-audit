package audit

import (
	"strings"
	"testing"
)

// Only the analyzer runs. Each source fixture formats a catalogue caption.
func TestPolicyTextTransforms(t *testing.T) {
	const policy = `{"protected_methods":{"refresh":"requireWriter"}}`
	source := strings.Replace(detectionFixture, "PLACE_GUARD", "", 1)
	source = strings.Replace(source, "import (", "import (\n words \"strings\"", 1)
	source = strings.Replace(source, "key, text);", "key, words.TrimSpace(text));", 1)
	cases := []struct {
		name, code string
		order bool
	}{
		{"known-import-alias", source, true},
		{"nested-format", strings.Replace(source, "words.TrimSpace(text)", `words.ToUpper(words.TrimSuffix(text, "."))`, 1), true},
		{"no-early-read", strings.Replace(source, `GetState("catalog", "record")`, `GetState("catalog", "draft")`, 1), false},
		{"different-import", strings.Replace(source, `words "strings"`, `words "classroom.example/text"`, 1), false},
		{"unbound-selector", strings.Replace(source, "key, words.TrimSpace(text)", "key, other.TrimSpace(text)", 1), false},
		{"unknown-inner-call", strings.Replace(source, "words.TrimSpace(text)", "words.TrimSpace(clean(text))", 1), false},
		{"callback-variant", strings.Replace(source, "words.TrimSpace(text)", "words.TrimFunc(text, choose)", 1), false},
		{"shadowed-import", strings.Replace(source, "func save(key, text string) protogo.Response {", "func save(key, text string) protogo.Response {\n words := localFormatter{}", 1), false},
		{"missing-operand", strings.Replace(source, "words.TrimSpace(text)", "words.TrimSpace()", 1), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, s := testDetectionSnapshot(t, tc.code, policy, "v2.3.4")
			result := Scan(s)
			paths := 0
			for _, p := range result.SecurityPaths {
				if p.Category != "CM-G07" {
					continue
				}
				paths++
				if p.Entry != "refresh" || p.Status != "RUNTIME_REACHABILITY_UNRESOLVED" || len(p.Effects) != 3 {
					t.Fatalf("wrong strength or scope: %+v", p)
				}
				for _, e := range p.Effects {
					if err := ValidateEvidence(s, e); err != nil {
						t.Fatal(err)
					}
				}
			}
			want := 0
			if tc.order { want = 1 }
			if paths != want { t.Fatalf("got %d conditional paths, want %d", paths, want) }
			for _, p := range scan(s, legacyDetectionRulesR60).SecurityPaths {
				if p.Category == "CM-G07" { t.Fatal("a historical report used the new rule") }
			}
		})
	}
}

func TestPolicyAdviceKeepsDeclaredGuard(t *testing.T) {
	src := strings.Replace(detectionFixture, "PLACE_GUARD", "", 1)
	src = strings.Replace(src, `return save("record", previous)`, `if err := sdk.Instance.PutState("catalog", "record", previous); err != nil { return sdk.Error("write failed") }
	return sdk.Success(nil)`, 1)
	const policy = `{"protected_methods":{"refresh":"requireWriter"}}`
	_, s := testDetectionSnapshot(t, src, policy, "v2.3.4")
	count := 0
	for _, f := range Scan(s).Findings {
		if f.Category == "CM-G06" && f.Fact == "policy requires guard requireWriter" {
			count++
			if !strings.Contains(f.Preconditions, "requireWriter") || !strings.Contains(f.Preconditions, "refresh") ||
				!strings.Contains(f.Suggestion, "requireWriter") || strings.Contains(f.Suggestion, "所有者") ||
				!strings.Contains(f.Suggestion, "错误处理") { t.Fatal(f) }
		}
	}
	if count != 1 { t.Fatalf("got %d declared-policy findings", count) }
	for _, f := range scan(s, legacyDetectionRulesR60).Findings {
		if f.Category == "CM-G06" && f.Fact == "policy requires guard requireWriter" && !strings.Contains(f.Suggestion, "所有者") {
			t.Fatal("historical wording changed")
		}
	}
}
