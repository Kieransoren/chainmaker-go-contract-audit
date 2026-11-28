package audit

import (
	"strings"
	"testing"
)

func TestFieldPromptPreservesSourceAndEarlierBindings(t *testing.T) {
	row := LocalCallBinding{ID: "field-ref", Kind: "CONCRETE_FIELD_METHOD", Receiver: "Counter", Target: "Read",
		ReceiverOrigin: &Evidence{Quote: "store *data.Counter"}, Use: Evidence{File: "entry.go", StartLine: 8},
		Declaration: Evidence{File: "data/counter.go", StartLine: 4, Quote: strings.Repeat("body", 1000)}}
	s := Snapshot{localCallUses: []LocalCallBinding{{ID: "old", Kind: "IMPORTED_FUNCTION"}, row}}
	input := map[string]interface{}{"files": "complete input"}
	p, data := addLocalPackageContext(s, "source", input, 10000)
	out := data.(map[string]interface{})
	index := out["declared_field_calls"].([]fieldPromptRow)
	if len(index) != 1 || index[0].ID != "field-ref" || index[0].TargetLine != 4 || index[0].Field != "store *data.Counter" || !strings.Contains(p, "declared_field_calls") {
		t.Fatalf("incorrect index: %+v", out)
	}
	if len(out["local_call_bindings"].([]LocalCallBinding)) != 1 || out["files"] != "complete input" || input["declared_field_calls"] != nil || strings.Contains(string(JSON(out)), "bodybody") {
		t.Fatal("prior input changed or duplicate body escaped")
	}
	p, data = addLocalPackageContext(s, "source", input, 10)
	if p != "source" || data.(map[string]interface{})["declared_field_calls"] != nil {
		t.Fatal("budget dropped original data")
	}
}
