package audit

import (
	"reflect"
	"testing"
)

func TestCrossPackageDeclarationBindings(t *testing.T) {
	const entry = `package main
import "example.org/contract/model"
func payload(p model.Envelope) string { return model.Send }
`
	const model = `package model
import "example.org/contract/shared"
const Send string = shared.Send
type Envelope struct { Message *shared.Message }
var Default = []byte("example")
var Enabled = true
`
	const shared = `package shared
import "fmt"
const Send string = "se" + "nd"
type Message struct { Text string }
var Defaults = map[string]string{Send: "body"}
func Unused() string { return fmt.Sprintf("%v", Defaults) }
`
	for _, tt := range []struct {
		name     string
		extra    string
		usage    string
		filename string
		proven   bool
	}{
		{"typed-constant-and-record", "", "", "", true},
		{"called-initializer", "\nvar Consulted = Unused()\n", "", "", false},
		{"package-init", "\nfunc init() { _ = Unused() }\n", "", "", false},
		{"method-on-nested-record", "\nfunc (Message) String() string { return \"text\" }\n", "", "", false},
		{"conditional-source-file", "", "", "shared/values_linux.go", false},
		{"function-value", "", "\nfunc other() func() string { return model.Exported }\n", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			filename := tt.filename
			if filename == "" {
				filename = "shared/values.go"
			}
			files := map[string]string{"go.mod": "module example.org/contract\n", "contract.go": entry + tt.usage,
				"model/model.go": model + "\nfunc Exported() string { return Send }\n", filename: shared + tt.extra}
			s := Snapshot{}
			for _, p := range []string{"go.mod", "contract.go", "model/model.go", filename} {
				b := []byte(files[p])
				s.Manifest.Files = append(s.Manifest.Files, File{Path: p, Size: len(b), SHA256: Hash(b), Data: b})
			}
			current := packageViewsForRules(s, RuleVersion)[0]
			old := packageViewsForRules(s, legacyDetectionRulesR69)[0]
			if !reflect.DeepEqual(old.unresolved, []string{"model"}) || len(old.data) != 0 {
				t.Fatalf("historical scope changed: %#v", old.unresolved)
			}
			if !tt.proven {
				if !reflect.DeepEqual(current.unresolved, []string{"model"}) {
					t.Fatalf("unsupported semantics were cleared: %#v", current.unresolved)
				}
				return
			}
			if len(current.unresolved) != 0 || len(current.bindings) != 1 || len(current.data) != 1 {
				t.Fatalf("missing declaration evidence: %#v %#v %#v", current.unresolved, current.bindings, current.data)
			}
			binding, data := current.bindings[0], current.data[0]
			if binding.Value != "send" || binding.Declaration.File != "model/model.go" || data.Name != "Envelope" ||
				data.Declaration.File != "model/model.go" || ValidateEvidence(s, data.Use) != nil ||
				ValidateEvidence(s, data.Declaration) != nil {
				t.Fatalf("invalid declarations: %#v %#v", binding, data)
			}
		})
	}
}
