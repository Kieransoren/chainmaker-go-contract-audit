package audit

import "testing"

func TestR77ScopedPackageStateDraftPreservesEvidenceAndRequiresDeclaredState(t *testing.T) {
	const use = "package fixture\nfunc modelled() int {\n local := data\n return local\n}\n"
	for _, tc := range []struct {
		name   string
		second string
		held   bool
	}{
		{"local declaration", "package fixture\nconst data = 1\n", true},
		{"global in sibling file", "package fixture\nvar data = 1\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Snapshot{Manifest: Manifest{Files: []File{{Path: "demo.go", Data: []byte(use)}, {Path: "vars.go", Data: []byte(tc.second)}}}}
			packets := planScopedDiscoveryPolicy(s, SDKReference{}, true, true, true)
			if len(packets) != 1 {
				t.Fatalf("expected one packet, got %d", len(packets))
			}
			_, anchors := indexedDiscoveryInput(packets[0])
			id := 0
			for i, anchor := range anchors {
				if anchor.File == "demo.go" && anchor.StartLine == 3 {
					id = i + 1
				}
			}
			drafts := scopedIndexedReply{Findings: []indexedDraft{{"CM-G03", id, "The variable storage may affect business logic.", "The output reads the stored value.", "Check the existing state model."}}}
			rows, out := verifyIndexedDraftsWithBinding(s, SDKReference{}, packets[0], 1, drafts, true, true)
			if len(rows) != 1 || rows[0].Evidence == nil || (len(out.Findings) == 0) != tc.held {
				t.Fatalf("unexpected scoped treatment: %+v %+v", rows, out)
			}
			if tc.held && (len(rows[0].Checks) != 1 || rows[0].Checks[0] != packageStateEvidenceMissing) {
				t.Fatalf("missing explicit review explanation: %+v", rows[0])
			}
		})
	}
}
