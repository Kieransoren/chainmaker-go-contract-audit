// Read-only diagnostic export of the production source-condition tool.
package main

import (
	"byns/audit/audit"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

type input struct {
	ID    string            `json:"case_id"`
	Path  string            `json:"path"`
	Files map[string]string `json:"files"`
}

func main() {
	manifest := flag.String("manifest", "", "pinned public manifest")
	out := flag.String("out", "", "new output file")
	flag.Parse()
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		panic("PROJECT_ROOT_REQUIRED")
	}
	raw, e := os.ReadFile(*manifest)
	if e != nil {
		panic(e)
	}
	var items []input
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&items) != nil || len(items) < 1 || len(items) > 64 {
		panic("BOUNDED_PUBLIC_INPUT_REQUIRED")
	}
	rows := []map[string]interface{}{}
	seen := map[string]bool{}
	for _, item := range items {
		if seen[item.ID] || item.ID == "" || !audit.SafeRelative(item.Path) {
			panic("DUPLICATE_OR_INVALID_INPUT")
		}
		seen[item.ID] = true
		s, e := audit.SnapshotDir(filepath.Join(root, filepath.FromSlash(item.Path)))
		if e != nil {
			panic(e)
		}
		if len(s.Manifest.Files) != len(item.Files) {
			panic("PIN_COUNT_MISMATCH")
		}
		for _, f := range s.Manifest.Files {
			if item.Files[f.Path] != f.SHA256 {
				panic("SOURCE_PIN_MISMATCH")
			}
		}
		sequences, copies := []audit.ReviewDecisionConstraint{}, []audit.ReviewDecisionConstraint{}
		for _, c := range audit.SourceStringConditions(s) {
			if c.Sequence != nil {
				sequences = append(sequences, c)
			}
			if c.InputCopy != nil {
				copies = append(copies, c)
			}
		}
		rows = append(rows, map[string]interface{}{"case_id": item.ID, "source_digest": s.Digest, "conditions": sequences, "input_copy_conditions": copies})
	}
	result := map[string]interface{}{"version": audit.StringSequenceVersion, "response_engine_version": audit.ResponseStringSequenceVersion, "engine": audit.UnifiedVersion, "rows": rows, "source_executed": false, "model_requests": 0, "chain_writes": 0}
	f, e := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		panic(e)
	}
	if _, e = f.Write(audit.JSON(result)); e != nil {
		panic(e)
	}
	if e = f.Close(); e != nil {
		panic(e)
	}
	fmt.Println("SOURCE_CONDITIONS_EXPORTED_WITHOUT_EXECUTION")
}
