package audit

import (
	"strings"
	"testing"
)

func TestDiscoverySourceDismissal(t *testing.T) {
	const write = `sdk.Instance.PutStateFromKeyByte(key, data)`
	const guarded = "if err := " + write + "; err != nil {\n\t\treturn sdk.Error(err.Error())\n\t}\n\treturn sdk.Success(nil)"
	const forwarded = "if err := " + write + "; err != nil {\n\t\treturn \"\", err\n\t}\n\treturn \"\", nil"
	const ledgerReason = "合约直接修改了链码状态，可能会影响持久化存储。"
	const ignoredReason = "合约在调用 sdk.Instance.PutStateFromKeyByte 时没有检查 SDK 操作的错误，这可能导致状态写入失败而没有被正确处理。"
	const policyReason = "numeric bounds are not caller authorization"
	type testCase struct {
		name, category, reason, body, quote, check string
		declaration, result, premise, suggestion   string
		unversioned, invalidAnchor                 bool
	}
	for _, test := range []testCase{
		{name: "handled-write", category: "CM-G04", reason: ignoredReason, body: guarded, quote: write, check: returnedWriteChecked},
		{name: "whole-init-line", category: "CM-G04", reason: ignoredReason, body: guarded, quote: "\tif err := " + write + "; err != nil {", check: returnedWriteChecked},
		{name: "check-and-forward", category: "CM-G04", reason: ignoredReason, body: forwarded, result: "(string, error)", quote: write, check: returnedWriteChecked, unversioned: true},
		{name: "ledger-only", category: "CM-G03", reason: ledgerReason, body: guarded, quote: write, check: ledgerNotPackageVar, unversioned: true},
		{name: "package-variable-retained", category: "CM-G03", reason: ledgerReason, body: guarded, quote: write, declaration: "var retained string\n"},
		{name: "explicit-global-claim-retained", category: "CM-G03", reason: ledgerReason + " 全局索引发生变化。", body: guarded, quote: write},
		{name: "different-authority-claim-retained", category: "CM-G03", reason: ledgerReason, body: guarded, quote: write, suggestion: "核对调用者对这条记录的权限。"},
		{name: "other-premise-retained", category: "CM-G03", reason: ledgerReason, body: guarded, quote: write, premise: "Only when an earlier write succeeded."},
		{name: "sdk-value-escape-retained", category: "CM-G03", reason: ledgerReason, body: "pointer := &sdk.Instance\n\t_ = pointer\n\t" + guarded, quote: write},
		{name: "unchecked-write-retained", category: "CM-G04", reason: ignoredReason, body: "_ = " + write + "\n\treturn sdk.Success(nil)", quote: write},
		{name: "successful-return-retained", category: "CM-G04", reason: ignoredReason, body: strings.Replace(guarded, "sdk.Error(err.Error())", "sdk.Success(nil)", 1), quote: write},
		{name: "different-error-retained", category: "CM-G04", reason: ignoredReason, body: "other := existingError\n\t" + strings.Replace(guarded, "err != nil", "other != nil", 1), quote: write},
		{name: "shadowed-sdk-retained", category: "CM-G04", reason: ignoredReason, body: "sdk := other\n\t" + guarded, quote: write},
		{name: "policy-only", category: "CM-G05", reason: policyReason, body: guarded, quote: write, check: policyTextRepeated},
		{name: "policy-with-independent-arithmetic-retained", category: "CM-G05", reason: policyReason, body: guarded, quote: write, suggestion: "Reject n above the bound before adding one."},
		{name: "unbound-policy-remains-failure", category: "CM-G05", reason: policyReason, body: guarded, quote: write, invalidAnchor: true},
		{name: "permission-untouched", category: "CM-G06", reason: ledgerReason, body: guarded, quote: write},
		{name: "reentry-untouched", category: "CM-G07", reason: ledgerReason, body: guarded, quote: write},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := test.result
			if result == "" {
				result = "pb.Response"
			}
			text := "package main\nimport sdk \"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk\"\n" +
				"import pb \"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo\"\n" +
				test.declaration + "func store(key string, data []byte) " + result + " {\n\t" + test.body + "\n}\n"
			_, source := testDetectionSnapshot(t, text, "", "v2.3.4")
			if test.unversioned {
				for i, f := range source.Manifest.Files {
					if f.Path == "go.mod" {
						source.Manifest.Files = append(source.Manifest.Files[:i], source.Manifest.Files[i+1:]...)
						break
					}
				}
			}
			draft := ModelFinding{Category: test.category, Reason: test.reason, Preconditions: "payload is a string", Suggestion: "validate payload before writing to the ledger"}
			if test.category == "CM-G03" {
				draft.Preconditions = "无特定前提条件"
			}
			if test.premise != "" {
				draft.Preconditions = test.premise
			}
			if test.suggestion != "" {
				draft.Suggestion = test.suggestion
			}
			offset := strings.Index(text, test.quote)
			if offset < 0 {
				t.Fatal("fixture quote is missing")
			}
			line := strings.Count(text[:offset], "\n") + 1
			draft.Evidence = Evidence{"main.go", offset, offset + len(test.quote), line, line, test.quote}
			if test.invalidAnchor {
				draft.Evidence.File = "different.go"
			}
			out := ModelOutput{Findings: []ModelFinding{draft}}
			call := QualityCall{Stage: "discovery", Usage: Usage{Provider: "ollama-local"}, RawOutput: string(JSON(out))}
			session := unifiedSession{source: source, r: Report{Mode: "audit", RulesetVersion: RuleVersion, Quality: &QualityReport{Calls: []QualityCall{call}}}}
			session.consumeDiscovery(out, nil)
			rows := session.r.Quality.DiscoveryDismissals
			if test.check == "" {
				if len(rows) != 0 {
					t.Fatal("independent or invalid evidence was dismissed")
				}
				if test.invalidAnchor && !session.partial {
					t.Fatal("bad citation lost its failure state")
				}
				return
			}
			if len(rows) != 1 || rows[0].Check != test.check || rows[0].Draft != draft || session.partial || len(session.r.Findings) != 0 {
				t.Fatalf("expected resolved dismissal of the model draft: %+v / %+v", rows, session.r.Diagnostics)
			}
			if err := validateDiscoveryDismissals(source, session.r); err != nil {
				t.Fatal(err)
			}
			rows[0].Check = "modified"
			if err := validateDiscoveryDismissals(source, session.r); err == nil {
				t.Fatal("modified proof passed verification")
			}
			session.r.Quality.DiscoveryDismissals = nil
			if err := validateDiscoveryDismissals(source, session.r); err == nil {
				t.Fatal("removed proof passed verification")
			}
		})
	}
}
