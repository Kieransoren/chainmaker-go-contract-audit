package audit

import (
	"strings"
	"testing"
)

const checkedStoreMapFixture = `package fixture
import (
    "fmt"
    "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)
func save(label string, value []byte) error {
    collection, err := sdk.NewStoreMap("labels", 1, 0)
    if err != nil {
        return fmt.Errorf("open labels: %w", err)
    }
    err = collection.Set([]string{label}, value)
    if err != nil {
        return fmt.Errorf(err.Error())
    }
    return nil
}
`

func TestDiscoverySourceLocalStoreMapNeedsConstructorAndSameError(t *testing.T) {
	for _, tc := range []struct {
		name, before, after string
		review              bool
	}{
		{name: "local checked write", review: true},
		{name: "ordinary error return", before: "return fmt.Errorf(err.Error())", after: "return err", review: true},
		{name: "same package has an unrelated declaration", before: "func save", after: "var workflowLabel string\nfunc save", review: true},
		{name: "store handle is shared", before: "func save", after: "var collection *sdk.StoreMap\nfunc save"},
		{name: "different constructor package", before: "\"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk\"", after: "sdk \"review.invalid/adapter\""},
		{name: "write handles success branch", before: "if err != nil {\n        return fmt.Errorf(err.Error())", after: "if err == nil {\n        return fmt.Errorf(err.Error())"},
		{name: "local binding replaced", before: "    err = collection.Set", after: "    collection = nil\n    err = collection.Set"},
		{name: "same-named result wrapped by another implementation", before: "return fmt.Errorf(err.Error())", after: "return wrapError(err)"},
		{name: "real access-control claim remains for review", review: false},
		{name: "unverified SDK stays for review", review: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := checkedStoreMapFixture
			if tc.before != "" {
				body = strings.Replace(body, tc.before, tc.after, 1)
			}
			if tc.name == "store handle is shared" {
				body = strings.Replace(body, "collection, err :=", "var err error\n    collection, err =", 1)
			}
			line := 0
			for i, text := range strings.Split(body, "\n") {
				if strings.Contains(text, "err = collection.Set") {
					line = i + 1
				}
			}
			s := Snapshot{Digest: Hash([]byte(body)), Manifest: Manifest{Files: []File{
				{Path: "go.mod", Data: []byte("module test.local/contract\n\ngo 1.17\n\nrequire " + storeRoleSDK + " v2.3.2\n")},
				{Path: "go.sum", Data: []byte(storeRoleSDK + " v2.3.2 " + storeRoleSDKSum + "\n")},
				{Path: "fixture.go", Data: []byte(body)},
			}}}
			if tc.name == "unverified SDK stays for review" {
				s.Manifest.Files[1].Data = nil
			}
			draft := ModelFinding{Category: "CM-G03", Evidence: Evidence{File: "fixture.go", StartLine: line},
				Reason:        "The save method writes to the collection store map using the Set method without checking if the operation was successful.",
				Preconditions: "The save method writes to the collection store map without checking if the write operation was successful.",
				Suggestion:    "Check the success of the Set operation before proceeding with the rest of the save method."}
			if tc.name == "real access-control claim remains for review" {
				draft.Suggestion += " Verify the caller's role before the update."
			}
			call := QualityCall{Stage: "discovery", Usage: Usage{Provider: "ollama-local"}, EvidenceProtocol: numberedDiscoveryPolicy,
				RawOutput: string(JSON(ModelOutput{Findings: []ModelFinding{draft}}))}
			rows := checkedDiscoveryDismissalsWithProofs(s, call, 1, true, true, true)
			if !tc.review {
				if len(rows) != 0 {
					t.Fatalf("unsupported claim dismissal: %+v", rows)
				}
				return
			}
			if len(rows) != 1 || rows[0].Check != localStoreMapErrorChecked || rows[0].Draft != draft {
				t.Fatalf("no bound checked-write proof: %+v", rows)
			}
			proof := rows[0].LocalStoreMap
			if proof.WriteFailure.StartLine != line+1 || proof.ConstructorFailure.StartLine != proof.LocalConstructor.StartLine+1 ||
				ValidateEvidence(s, proof.WriteFailure) != nil || ValidateEvidence(s, proof.LocalConstructor) != nil {
				t.Fatalf("unexpected checked-write anchors: %+v", proof)
			}
			q := &QualityReport{Calls: []QualityCall{call}}
			historical := Report{Mode: "audit", RulesetVersion: RuleVersion, EngineDigest: "prior", Quality: q}
			if err := validateDiscoveryDismissals(s, historical); err != nil {
				t.Fatal(err)
			}
			recorded := historical
			recorded.EngineDigest = EngineDigest()
			q.DiscoveryDismissals = rows
			if err := validateDiscoveryDismissals(s, recorded); err != nil {
				t.Fatal(err)
			}
			proof.WriteFailure.StartLine++
			if err := validateDiscoveryDismissals(s, recorded); err == nil {
				t.Fatal("read-back accepted a tampered error guard")
			}
		})
	}
}
