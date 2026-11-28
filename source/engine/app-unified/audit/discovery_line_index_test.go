package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func largeDiscoveryIndex(t *testing.T) (Snapshot, map[string]interface{}) {
	t.Helper()
	dir, _ := qualityFixture(t, "package sample\r\n\r\n"+strings.Repeat("// 界限\t重复\r\n", 170)+"// tail")
	if err := os.WriteFile(filepath.Join(dir, "second.go"), []byte("package sample\n// 界限\t重复\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s, sourceInput(&unifiedSession{source: s, r: Report{Quality: &QualityReport{}}})
}

func TestCompactDiscoveryLineRoundTrip(t *testing.T) {
	s, data := largeDiscoveryIndex(t)
	before, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	prompt, index := fitIndexedDiscoveryContext(s, discoveryContract, data, false)
	grouped, ok := index["source_line_index"].([][2]interface{})
	if !ok || len(grouped) != 2 || index["source_lines"] != nil || !strings.Contains(prompt, compactLineInstruction) {
		t.Fatal("formal discovery did not choose the compact index")
	}
	files := map[string]string{}
	for _, f := range data["files"].([]map[string]string) {
		files[f["path"]] = f["source"]
	}
	var restored []Evidence
	for _, group := range grouped {
		name := group[0].(string)
		for _, pos := range group[1].([][3]int) {
			line, a, b := pos[0], pos[1], pos[2]
			e := Evidence{File: name, Start: a, End: b, StartLine: line, EndLine: line, Quote: files[name][a:b]}
			if ValidateEvidence(s, e) != nil {
				t.Fatal(e)
			}
			restored = append(restored, e)
		}
	}
	if !reflect.DeepEqual(restored, data["source_lines"]) {
		t.Fatal("citation roundtrip mismatch")
	}
	for k, v := range data {
		if k != "source_lines" && !reflect.DeepEqual(index[k], v) {
			t.Fatal("changed unrelated input", k)
		}
	}
	after, _ := json.Marshal(data)
	if string(before) != string(after) {
		t.Fatal("modified caller input")
	}
}

func TestCompactDiscoveryRejectsUnboundInputs(t *testing.T) {
	checks := map[string]func(map[string]interface{}){
		"shifted position":  func(m map[string]interface{}) { m["source_lines"].([]Evidence)[0].Start++ },
		"wrong quote":       func(m map[string]interface{}) { m["source_lines"].([]Evidence)[1].Quote = "foreign" },
		"duplicate row":     func(m map[string]interface{}) { rows := m["source_lines"].([]Evidence); rows[2] = rows[1] },
		"missing row":       func(m map[string]interface{}) { rows := m["source_lines"].([]Evidence); m["source_lines"] = rows[1:] },
		"foreign file":      func(m map[string]interface{}) { m["files"].([]map[string]string)[0]["path"] = "outside.go" },
		"source changed":    func(m map[string]interface{}) { m["files"].([]map[string]string)[1]["source"] += " " },
		"incomplete source": func(m map[string]interface{}) { m["files"] = m["files"].([]map[string]string)[:1] },
		"reserved key":      func(m map[string]interface{}) { m["source_line_index"] = true },
	}
	for name, change := range checks {
		t.Run(name, func(t *testing.T) {
			s, data := largeDiscoveryIndex(t)
			change(data)
			if _, _, ok := compactDiscoveryLines(s, discoveryContract, data); ok {
				t.Fatal("accepted unbound index")
			}
		})
	}
}

func TestSmallDiscoveryInputKeepsVerbatimCitations(t *testing.T) {
	_, s := qualityFixture(t, "package sample\n// short\n")
	m := sourceInput(&unifiedSession{source: s, r: Report{Quality: &QualityReport{}}})
	prompt, out := fitIndexedDiscoveryContext(s, discoveryContract, m, false)
	if prompt != discoveryContract || !reflect.DeepEqual(m, out) {
		t.Fatal("small input changed")
	}
}
