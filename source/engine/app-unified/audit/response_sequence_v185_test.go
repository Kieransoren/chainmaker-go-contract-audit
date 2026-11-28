package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const responseCaller185 = `var history string
func record(raw string)protogo.Response{captured:=history;history=raw;value:=captured+"::"+raw;return persist(value)}`
const responseHelper185 = `func persist(value string)protogo.Response{if err:=cm.Instance.PutState("receipts","item",value);err!=nil{return cm.Error(err.Error())};return cm.Success([]byte(value))}`

func responseFixture185(t *testing.T, caller, helper string, extra map[string]string) Snapshot {
	t.Helper()
	dir, _ := qualityFixture(t, "package p\n")
	files := map[string]string{
		"logic.go":   "package p\nimport(\"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo\")\n" + caller,
		"storage.go": "package p\nimport(cm \"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk\";\"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo\")\n" + helper,
		"go.mod":     "module fixture\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n",
	}
	for name, text := range extra {
		files[name] = text
	}
	for name, text := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.stringSequencesEnabled = true
	s.decisionProofs = buildDecisionProofs(s)
	return s
}

func TestV185CheckedResponseHelperHasBoundSequentialConditions(t *testing.T) {
	s := responseFixture185(t, responseCaller185, responseHelper185, nil)
	facts := SourceStringSequences(s)
	if len(facts) != 1 || facts[0].Sequence == nil || len(facts[0].Sequence.Cases) != 4 {
		t.Fatal("Response helper source path not proved", facts)
	}
	c := facts[0]
	if c.Sequence.Version != "source-string-sequences/1.1" || c.SourceDigest != s.Digest || !strings.Contains(string(JSON(c)), "checked_response_forwarding") {
		t.Fatal("missing source/helper/version provenance", c)
	}
	for i, item := range c.Sequence.Cases {
		first, second := item.Steps[0], item.Steps[1]
		want := "::current"
		if i%2 == 1 {
			want = "prior::current"
		}
		if second.Written != want || second.Returned == nil || *second.Returned != want || second.After["history"] != "current" || first.After["history"] != first.Input {
			t.Fatal(item)
		}
		if (first.Returned != nil) != first.WriteSucceeds {
			t.Fatal("SDK failure incorrectly returned success", item)
		}
	}
	if ValidateEvidence(s, c.Evidence) != nil || ValidateEvidence(s, c.Operation) != nil || ValidateEvidence(s, c.Condition) != nil || c.Operation.File != "storage.go" {
		t.Fatal("helper evidence not bound to actual file", c)
	}
	for _, e := range []Evidence{c.ResponseForward.CallerCall, c.ResponseForward.Argument, c.ResponseForward.Write, c.ResponseForward.ErrorReturn, c.ResponseForward.SuccessReturn} {
		if ValidateEvidence(s, e) != nil {
			t.Fatal("forwarding evidence not bound", e)
		}
	}
	text := sequencePreconditions(c)
	if !strings.Contains(text, "::current") || !strings.Contains(text, "prior::current") || !strings.Contains(text, "record -> persist") || !strings.Contains(text, "SDK 回调") {
		t.Fatal(text)
	}
}

func TestV185ResponseInputCopyCannotSupportHistoryRisk(t *testing.T) {
	s := responseFixture185(t, `var history string
func record(raw string)protogo.Response{history=raw;value:=history;return persist(value)}`, responseHelper185, nil)
	var copy *ReviewDecisionConstraint
	for _, c := range s.decisionProofs.constraints {
		if c.InputCopy != nil {
			x := c
			copy = &x
		}
	}
	if copy == nil || len(SourceStringSequences(s)) != 0 {
		t.Fatal("current input misclassified as historical or left unproved", s.decisionProofs)
	}
	f := Finding{Category: "CM-G03", Evidence: copy.Evidence, Reason: "prior history affects current input"}
	checks := semanticReviewChecks(s, f, ReviewDecision{Disposition: "accept"})
	if !strings.Contains(strings.Join(checks, ","), "SEQUENTIAL_INPUT_COPY_DOES_NOT_ESTABLISH_GLOBAL_DEFECT") {
		t.Fatal(checks)
	}
}

func TestV185UnsupportedResponseHelpersNeverPublishCases(t *testing.T) {
	for name, helper := range map[string]string{
		"unchecked":          `func persist(value string)protogo.Response{_ = cm.Instance.PutState("receipts","item",value);return cm.Success([]byte(value))}`,
		"different-response": strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1),
		"transformed-write":  strings.Replace(responseHelper185, `"item",value`, `"item","changed"+value`, 1),
		"dynamic-namespace":  strings.Replace(responseHelper185, `"receipts","item"`, `value,"item"`, 1),
		"recursion":          `func persist(value string)protogo.Response{return persist(value)}`,
		"extra-write":        strings.Replace(responseHelper185, `return cm.Success`, `cm.Instance.PutState("x","y",value);return cm.Success`, 1),
		"success-on-error":   strings.Replace(responseHelper185, `cm.Error(err.Error())`, `cm.Success([]byte(value))`, 1),
		"named-results":      strings.Replace(responseHelper185, `)protogo.Response`, `)(result protogo.Response)`, 1),
		"variadic":           strings.Replace(responseHelper185, `value string`, `value ...string`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			s := responseFixture185(t, responseCaller185, helper, nil)
			if cs := SourceStringSequences(s); len(cs) != 0 {
				t.Fatal("unsupported helper assumed equivalent", cs)
			}
		})
	}
}

func TestV185ResponseScopeRejectsShadowingAndOtherGlobalWriters(t *testing.T) {
	for name, extra := range map[string]map[string]string{
		"external-global-use": {"other.go": `package p;func changed(){history="external"}`},
		"builtin-type-shadow": {"other.go": `package p;type string int`},
		"builtin-byte-shadow": {"other.go": `package p;type byte int16`},
		"builtin-nil-shadow":  {"other.go": `package p;var nil=1`},
		"function-variable":   {"other.go": `package p;var persist=func(x string)string{return x}`},
		"other-package":       {"storage.go": "package other\nimport(cm \"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk\";\"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo\")\n" + responseHelper185},
		"other-directory":     {"storage.go": "package p\n", "child/storage.go": "package p\nimport(cm \"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk\";\"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo\")\n" + responseHelper185},
	} {
		t.Run(name, func(t *testing.T) {
			s := responseFixture185(t, responseCaller185, responseHelper185, extra)
			if cs := SourceStringSequences(s); len(cs) != 0 {
				t.Fatal("unbound symbol/global scope accepted", cs)
			}
		})
	}
}

func TestV185ResponseCaseBindingPreservesRawModelTextAndVersion(t *testing.T) {
	s := responseFixture185(t, responseCaller185, responseHelper185, nil)
	cs := SourceStringSequences(s)
	if len(cs) != 1 {
		t.Fatal(cs)
	}
	c := cs[0]
	f := Finding{Category: "CM-G03", Evidence: c.Evidence, Preconditions: "first empty history means no prefix; later arbitrary input guarantees nonempty history"}
	d := ReviewDecision{Disposition: "accept", PreconditionCases: c.Sequence.Required}
	b, checks := bindSequencePreconditions(s, f, d)
	if b == nil || len(checks) != 0 || b.ModelText != f.Preconditions || b.Policy != ResponseStringSequenceVersion || b.SourceDigest != s.Digest || b.ConstraintID != c.ID || !strings.Contains(b.Text, "::current") {
		t.Fatal(b, checks)
	}
	d.PreconditionCases = []string{"sc_foreign", c.Sequence.Required[1]}
	if b, checks := bindSequencePreconditions(s, f, d); b != nil || len(checks) == 0 {
		t.Fatal("unbound case accepted", b, checks)
	}
}

func TestV185ResponseLegacyAndPayloadBudgetRemainUnsupported(t *testing.T) {
	s := responseFixture185(t, responseCaller185, responseHelper185, nil)
	s.legacyResponseSequences = true
	s.decisionProofs = buildDecisionProofs(s)
	if cs := SourceStringSequences(s); len(cs) != 0 {
		t.Fatal("legacy source facts changed", cs)
	}
	large := strings.Replace(responseCaller185, `"::"`, `"`+strings.Repeat("x", 2000)+`"`, 1)
	s = responseFixture185(t, large, responseHelper185, nil)
	if cs := SourceStringSequences(s); len(cs) != 0 {
		t.Fatal("unbounded packet published", cs)
	}
}
