package audit

import "testing"

func TestR79SentinelRebuttalUsesActualDeclarationAndAllPackageReferences(t *testing.T) {
	const draftQuote = `var errMissing = errors.New("missing")`
	draft := ModelFinding{Category: "CM-G03", Evidence: Evidence{File: "main.go", Quote: draftQuote},
		Reason:        "The variable `errMissing` is a package variable, which can be modified by other parts of the package.",
		Preconditions: "None", Suggestion: "Make the value local."}
	const declaration = `package fixture
import "errors"
var (
  errMissing  = errors.New("missing")
)
`
	for _, tc := range []struct {
		name  string
		file  string
		body  string
		proof bool
	}{
		{"read across files", "main.go", "func check() error { return errMissing }", true},
		{"unused declaration", "main.go", "func check() error { return nil }", true},
		{"reassignment", "main.go", "func check() { errMissing = nil }", false},
		{"address taken", "main.go", "func check() *error { return &errMissing }", false},
		{"ambiguous declaration", "main.go", "var errMissing = nil", false},
		{"different build variant", "main_linux.go", "func check() error { return errMissing }", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := Snapshot{Digest: Hash([]byte(declaration)), Manifest: Manifest{Files: []File{
				{Path: "dal.go", Data: []byte(declaration)}, {Path: tc.file, Data: []byte("package fixture\n" + tc.body + "\n")},
			}}}
			call := QualityCall{Stage: "discovery", Usage: Usage{Provider: "ollama-local"}, RawOutput: string(JSON(ModelOutput{Findings: []ModelFinding{draft}}))}
			if before := checkedDiscoveryDismissals(source, call, 1, false); len(before) != 0 {
				t.Fatalf("legacy rules unexpectedly changed: %+v", before)
			}
			rows := checkedDiscoveryDismissals(source, call, 1, true)
			if !tc.proof {
				if len(rows) != 0 {
					t.Fatalf("unproven escape or mutation was dismissed: %+v", rows)
				}
				return
			}
			if len(rows) != 1 || rows[0].Check != returnedSentinelOnly || rows[0].Draft != draft ||
				rows[0].Anchor.File != "dal.go" || rows[0].Anchor.StartLine != 4 || ValidateEvidence(source, rows[0].Anchor) != nil {
				t.Fatalf("wrong original or proof anchor: %+v", rows)
			}
		})
	}
}
