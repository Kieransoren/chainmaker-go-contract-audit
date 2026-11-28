package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const echoDeclaration187 = "persist and return the supplied value unchanged; package history is not an agreed input. Propagate SDK write failures."
const ackDeclaration187 = "persist the supplied value unchanged. On success return the literal acknowledgement accepted; returning the supplied input instead would violate this declaration. Package history is not an agreed input. Propagate SDK write failures."
const directCopy187 = `var history string
func record(raw string)protogo.Response{value:=raw;return persist(value)}`
const canonicalRouter187 = `type Contract struct{}
func(*Contract)InvokeContract(method string)protogo.Response{if method!="submit"{return cm.Error("unknown")};return record(string(cm.Instance.GetArgs()["value"]))}`

func returnFixture187(t *testing.T, declaration, router, caller, helper string, extra map[string]string) Snapshot {
	t.Helper()
	files := map[string]string{"entry.go": "// Business: " + declaration + "\npackage p\nimport(cm \"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk\";\"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo\")\n" + router}
	for n, text := range extra {
		files[n] = text
	}
	return responseFixture185(t, caller, helper, files)
}

func TestV187PureReturnMismatchIsVisibleWithZeroBaseFindings(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, directCopy187, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	if fs := Scan(s).Findings; len(fs) != 0 {
		t.Fatal("not a pure return case", fs)
	}
	checks := SourceReturnChecks(s)
	if len(checks) != 1 || checks[0].SourceStatus != "RETURN_MISMATCH" || checks[0].Contract == nil || checks[0].Contract.Mode != "CURRENT_INPUT" || checks[0].Witness == nil || checks[0].Witness.SuccessPayload == nil || *checks[0].Witness.SuccessPayload == checks[0].Witness.RequiredReturn {
		t.Fatal("pure return mismatch disappeared", checks)
	}
	c := checks[0].Contract
	if c.Authority != "SOURCE_COMMENT_ONLY_UNCONFIRMED" || c.SourceDigest != s.Digest || c.Method != "submit" || c.Argument != "value" || c.Caller != "record" {
		t.Fatal("unbound or approved requirement", c)
	}
	for _, e := range []Evidence{c.Declaration, c.Router, c.RouteCall} {
		if ValidateEvidence(s, e) != nil {
			t.Fatal("requirement/route evidence invalid", e)
		}
	}
}

func TestV187ExplicitAcknowledgementMustStayDistinctFromEcho(t *testing.T) {
	s := returnFixture187(t, ackDeclaration187, canonicalRouter187, directCopy187, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	checks := SourceReturnChecks(s)
	if len(checks) != 1 || checks[0].SourceStatus != "RETURN_MATCH_WITHIN_SCOPE" || checks[0].Contract == nil || checks[0].Contract.Mode != "CONSTANT_ACK" || checks[0].Contract.Constant == nil || *checks[0].Contract.Constant != "accepted" {
		t.Fatal("allowed ack treated as echo or unknown", checks)
	}
}

func TestV187AmbiguousOrNegatedDeclarationsNeverBecomeRequirements(t *testing.T) {
	for _, header := range []string{
		"persist the supplied value unchanged. The success response is application-specific and needs separate requirements review. Propagate SDK write failures.",
		"do not persist and return the supplied value unchanged; this is an obsolete quotation.",
		`earlier text "persist and return the supplied value unchanged" is obsolete; confirm separately.`,
	} {
		t.Run(header[:12], func(t *testing.T) {
			s := returnFixture187(t, header, canonicalRouter187, directCopy187, responseHelper185, nil)
			checks := SourceReturnChecks(s)
			if len(checks) != 1 || checks[0].SourceStatus != "UNKNOWN_DECLARATION" || checks[0].Contract != nil {
				t.Fatal("guessed a source requirement", checks)
			}
		})
	}
}

func TestV187DeclarationMustBindActualSupportedRouter(t *testing.T) {
	for name, router := range map[string]string{
		"different-target":     strings.Replace(canonicalRouter187, "return record(", "return unrelated(", 1),
		"different-directory":  canonicalRouter187,
		"positive-guard-shape": `type Contract struct{};func(*Contract)InvokeContract(method string)protogo.Response{if method=="submit"{return record(string(cm.Instance.GetArgs()["value"]))};return cm.Error("unknown")}`,
	} {
		t.Run(name, func(t *testing.T) {
			extra := map[string]string{}
			if name == "different-directory" {
				extra["entry.go"] = "package p"
				extra["other/entry.go"] = "// Business: " + echoDeclaration187 + "\npackage p\n" + router
			}
			s := returnFixture187(t, echoDeclaration187, router, directCopy187, responseHelper185, extra)
			checks := SourceReturnChecks(s)
			if len(checks) != 1 || checks[0].SourceStatus != "UNKNOWN_ROUTE" || checks[0].Contract != nil {
				t.Fatal("unrelated or unsupported route accepted", checks)
			}
		})
	}
}

func TestV187SourceRequirementIdentifiersAreSourceBound(t *testing.T) {
	a := returnFixture187(t, echoDeclaration187, canonicalRouter187, directCopy187, responseHelper185, nil)
	b := returnFixture187(t, ackDeclaration187, canonicalRouter187, directCopy187, responseHelper185, nil)
	x, y := SourceReturnChecks(a), SourceReturnChecks(b)
	if len(x) != 1 || len(y) != 1 || x[0].ID == y[0].ID || x[0].Contract.ID == y[0].Contract.ID || x[0].SourceDigest == y[0].SourceDigest {
		t.Fatal("requirements reused across different source", x, y)
	}
}

func TestV187PrefrozenAuthoredControlsHaveNoBaseRuleFindings(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("authored corpus not available")
	}
	folders, err := os.ReadDir(filepath.Join(root, "datasets-return-v187/contracts"))
	if err != nil {
		t.Fatal(err)
	}
	if len(folders) != 4 {
		t.Fatal("authored denominator changed")
	}
	for _, folder := range folders {
		s, err := SnapshotDir(filepath.Join(root, "datasets-return-v187/contracts", folder.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if fs := Scan(s).Findings; len(fs) != 0 {
			t.Fatal("pure return control has a base rule finding", folder.Name(), fs)
		}
	}
}
