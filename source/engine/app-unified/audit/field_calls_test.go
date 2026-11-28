package audit

import (
	"strings"
	"testing"
)

func TestDeclaredFieldCall(t *testing.T) {
	const model = "package format\ntype Shelf struct{}\nfunc (*Shelf) Label(n int) string {return \"x\"}\n"
	const declaration = "package main\nimport api \"library.example/format\"\ntype Desk struct { shelf *api.Shelf }\n"
	const method = "package main\nfunc (d *Desk) Render() string { return d.shelf.Label(1) }\nfunc main(){}\n"
	for _, tc := range []struct {
		name, types, main, library string
		want                       bool
	}{
		{"two files and alias", declaration, method, model, true},
		{"value field", strings.Replace(declaration, "*api.Shelf", "api.Shelf", 1), method, model, true},
		{"unrelated receiver", declaration, strings.Replace(method, "d.shelf.Label", "other.shelf.Label", 1), model, false},
		{"shadowed receiver", declaration, strings.Replace(method, "return d.shelf.Label(1)", "{ d := struct{ shelf interface{ Label(int) string } }{}; return d.shelf.Label(1) }", 1), model, false},
		{"interface field", declaration, method, "package format\ntype Shelf interface { Label(int) string }\n", false},
		{"type alias", declaration, method, strings.Replace(model, "type Shelf struct{}", "type base struct{}; type Shelf = base", 1), false},
		{"different receiver", declaration, method, strings.Replace(model, "func (*Shelf)", "type Other struct{}\nfunc (*Other)", 1), false},
		{"literal method field", declaration, method, "package format\ntype Shelf struct { Label func(int) string }\n", false},
		{"variadic", declaration, method, strings.Replace(model, "n int", "n ...int", 1), false},
		{"different arity", declaration, strings.Replace(method, "Label(1)", "Label()", 1), model, false},
		{"nested closure", declaration, strings.Replace(method, "return d.shelf.Label(1)", "return func()string {return d.shelf.Label(1)}()", 1), model, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := graphFixture(t, map[string]string{"service/cmd/main.go": tc.main, "service/cmd/type.go": tc.types, "sources/lib/value.go": tc.library})
			views := packageViews(s)
			var calls []LocalCallBinding
			for _, p := range views {
				for _, row := range p.view.localCallUses {
					if row.Kind == "CONCRETE_FIELD_METHOD" {
						calls = append(calls, row)
					}
				}
			}
			if !tc.want {
				if len(calls) != 0 {
					t.Fatalf("unexpected binding: %+v", calls)
				}
				return
			}
			if len(calls) != 1 {
				t.Fatalf("got %d fields", len(calls))
			}
			c := calls[0]
			if c.Target != "Label" || c.Receiver != "Shelf" || c.Import.File != "service/cmd/type.go" || c.Use.File != "service/cmd/main.go" || c.Declaration.File != "sources/lib/value.go" || c.ReceiverOrigin == nil || c.ReceiverOrigin.File != "service/cmd/type.go" || c.Constructor != nil {
				t.Fatalf("wrong bindings: %+v", c)
			}
			for _, e := range []Evidence{c.Import, c.Use, c.Declaration, *c.ReceiverOrigin} {
				if err := ValidateEvidence(s, e); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
