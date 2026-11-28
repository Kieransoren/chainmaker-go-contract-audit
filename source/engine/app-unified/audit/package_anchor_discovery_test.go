package audit

import (
	"reflect"
	"testing"
)

func TestR82AnchorsPreservePhysicalSourceAndContext(t *testing.T) {
	const raw = "package sample\r\n\r\nvar label = \"审批\""
	const path = "sample.go"
	input := map[string]interface{}{"files": []map[string]string{{"path": path, "source": raw}},
		"local_call_bindings": []string{"preserved metadata"}}
	numbered, lines := packageAnchorInput(input)
	const want = "1\tpackage sample\r\n2\t\r\n3\tvar label = \"审批\""
	if got := numbered["files"].([]map[string]string)[0]["source"]; got != want ||
		!reflect.DeepEqual(input["local_call_bindings"], numbered["local_call_bindings"]) ||
		input["files"].([]map[string]string)[0]["source"] != raw {
		t.Fatalf("source or context changed: %q", got)
	}
	source := Snapshot{Manifest: Manifest{Files: []File{{Path: path, Data: []byte(raw)}}}}
	for i, e := range lines[path] {
		if e.StartLine != i+1 || ValidateEvidence(source, e) != nil {
			t.Fatalf("anchor %d does not apply to original bytes", i+1)
		}
	}
}

func TestR82ProseCannotIntroduceDifferentAnchor(t *testing.T) {
	const path = "sample.go"
	const raw = "package sample\nfunc sample() int { return 0 }\n"
	s := &unifiedSession{source: Snapshot{Manifest: Manifest{Files: []File{{Path: path, Data: []byte(raw)}}}},
		r: Report{Quality: &QualityReport{}}}
	_, lines := packageAnchorInput(map[string]interface{}{"files": []map[string]string{{"path": path, "source": raw}}})
	point := packageAnchorPoint{Category: "CM-G05", File: path, Line: 2}
	anchor, ok := s.bindPackageAnchor(point, lines[path])
	if !ok || anchor.Evidence.StartLine != 2 {
		t.Fatal("valid anchor is missing")
	}
	copy := anchor
	copy.Category = "CM-G06"
	s.consumePackageAnchorProse([]ModelFinding{anchor}, ModelOutput{Findings: []ModelFinding{copy}})
	if !s.partial || len(s.r.Findings) != 0 || len(s.r.Diagnostics) != 2 ||
		s.r.Diagnostics[0].Code != "PACKAGE_ANCHOR_PROSE_CHANGED_SOURCE" || s.r.Diagnostics[1].Code != "PACKAGE_ANCHOR_PROSE_UNRESOLVED" {
		t.Fatalf("a different category escaped the bound prose stage: %+v", s.r.Diagnostics)
	}
	s.scan.Findings = []Finding{{Category: anchor.Category, Origin: "RULE", Evidence: anchor.Evidence}}
	if _, admitted := s.bindPackageAnchor(point, lines[path]); admitted || len(s.scan.Findings) != 1 {
		t.Fatal("an existing rule was replaced or duplicated")
	}
}
