package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func flowSnapshot211(t *testing.T, files map[string]string) Snapshot {
	t.Helper()
	dir := t.TempDir()
	for n, text := range files {
		if e := os.WriteFile(filepath.Join(dir, n), []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
	}
	s, e := SnapshotDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	s.closedFlows211 = true
	s.closedFlowAnalysis211 = buildClosedFlows211(s)
	return s
}
func flowFinding211(t *testing.T, s Snapshot, file, quote, category string) Finding {
	t.Helper()
	for _, f := range s.Manifest.Files {
		if f.Path != file {
			continue
		}
		at := strings.Index(string(f.Data), quote)
		if at < 0 {
			t.Fatal("evidence fixture missing")
		}
		line := strings.Count(string(f.Data[:at]), "\n") + 1
		return Finding{Category: category, Evidence: Evidence{File: file, Start: at, End: at + len(quote), StartLine: line, EndLine: line, Quote: quote}}
	}
	t.Fatal("file missing")
	return Finding{}
}
func TestV211ClosedMapProofDiversityAndEscapes(t *testing.T) {
	base := strings.ReplaceAll(`package p\n`+imports211+`)\nvar recent=map[string]string{}\nfunc materialize(raw string)string{recent["record"]=raw;return recent["record"]}\n`+caller211, `\n`, "\n")
	cases := []struct {
		name, source string
		want         bool
	}{
		{"plain", base, true},
		{"renamed", strings.NewReplacer("recent", "memo", "materialize", "copyValue", "raw", "entry").Replace(base), true},
		{"nil map", strings.Replace(base, "recent=map[string]string{}", "recent map[string]string", 1), false},
		{"exported map", strings.ReplaceAll(base, "recent", "Recent"), false},
		{"different return key", strings.Replace(base, `return recent["record"]`, `return recent["other"]`, 1), false},
		{"dynamic key", strings.ReplaceAll(base, `["record"]`, `[raw]`), false},
		{"alias escape", base + "\nvar alias=recent\n", false},
		{"exported escaping helper", strings.ReplaceAll(base, "materialize", "Materialize"), false},
		{"function escape", base + "\nvar leaked=materialize\n", false},
		{"unproved second caller", base + "\nfunc other(raw string)string{return materialize(raw)}\n", false},
		{"two proved callers", base + "\n" + strings.Replace(caller211, "func commit", "func another", 1), true},
		{"unchecked write", strings.Replace(base, `if err:=sdk.Instance.PutState("journal","record",value);err!=nil{return sdk.Error(err.Error())}`, `_=sdk.Instance.PutState("journal","record",value)`, 1), false},
		{"extra callback", strings.Replace(base, `return recent["record"]`, `sideEffect();return recent["record"]`, 1) + "\nfunc sideEffect(){}", false},
		{"goroutine", base + "\nfunc async(){go func(){}()}\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := flowSnapshot211(t, map[string]string{"main.go": tc.source})
			got := len(s.closedFlowAnalysis211.Witnesses) > 0
			if got != tc.want {
				t.Fatalf("witness=%t want%t", got, tc.want)
			}
			if got {
				before := string(JSON(s.closedFlowAnalysis211))
				for i := 0; i < 10; i++ {
					if string(JSON(buildClosedFlows211(s))) != before {
						t.Fatal("nondeterministic proof")
					}
				}
			}
		})
	}
}
func TestV211CrossFileMapProofBindingAndIsolation(t *testing.T) {
	s := flowSnapshot211(t, map[string]string{"state.go": "package p\nvar recent=map[string]string{}\n", "helper.go": `package p
func materialize(raw string)string{recent["record"]=raw;return recent["record"]}
`, "caller.go": "package p\n" + imports211 + ")\n" + caller211})
	f := flowFinding211(t, s, "helper.go", `recent["record"]=raw`, "CM-G03")
	w := closedFlowFor211(s, f)
	if w == nil || len(w.References) != 3 {
		t.Fatal("cross-file object binding failed")
	}
	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				copy := closedFlowFor211(s, f)
				if copy == nil {
					t.Error("proof disappeared")
					continue
				}
				copy.References[0].Quote = "poisoned"
			}
		}()
	}
	wg.Wait()
	if closedFlowFor211(s, f) == nil {
		t.Fatal("copy poisoned immutable index")
	}
	raw := JSON(s.closedFlowAnalysis211)
	var altered ClosedFlowAnalysis211
	json.Unmarshal(raw, &altered)
	s.closedFlowAnalysis211 = &altered
	s.closedFlowAnalysis211.Witnesses[0].References[0].Quote = "changed"
	if closedFlowFor211(s, f) != nil {
		t.Fatal("tampered proof trusted")
	}
	s.closedFlowAnalysis211 = nil
	s.Policy.Numeric = map[string]Range{"units": {Min: 1, Max: 9}}
	s.closedFlowAnalysis211 = &altered
	if closedFlowFor211(s, f) != nil {
		t.Fatal("policy rebound proof")
	}
}
func TestV211DiagnosticFlowShapesAndNegativeControls(t *testing.T) {
	source := `package p
import("os";"strings";"log")
func materialize(raw string)string{region:=strings.TrimSpace(os.Getenv("ZONE"));log.Print(region);return raw}
`
	for _, tc := range []struct {
		name, source string
		want         bool
	}{
		{"assigned", source, true},
		{"direct", strings.Replace(source, `region:=strings.TrimSpace(os.Getenv("ZONE"));log.Print(region)`, `log.Print(os.Getenv("ZONE"))`, 1), true},
		{"println", strings.Replace(source, "log.Print(", "log.Println(", 1), true},
		{"return env", strings.Replace(source, "return raw", "return region", 1), false},
		{"logger redirect", source + "func init(){log.SetOutput(nil)}\n", false},
		{"logger fatal", strings.Replace(source, "log.Print(", "log.Fatal(", 1), false},
		{"logger panic", strings.Replace(source, "log.Print(", "log.Panic(", 1), false},
		{"callback logger", strings.Replace(source, "log.Print(", "custom(", 1) + "func custom(v string){}\n", false},
		{"extra effect", strings.Replace(source, "return raw", "other();return raw", 1) + "func other(){}\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := flowSnapshot211(t, map[string]string{"main.go": tc.source})
			if (len(s.closedFlowAnalysis211.Witnesses) > 0) != tc.want {
				t.Fatal("diagnostic scope incorrect")
			}
		})
	}
}

func TestV211CrossFileBuiltinShadowAndAmbiguousSymbolsStayUnproved(t *testing.T) {
	for _, decl := range []string{"type string int", "type byte uint16", "var nil error", "var materialize=func(v string)string{return v}"} {
		t.Run(decl, func(t *testing.T) {
			s := flowSnapshot211(t, map[string]string{"state.go": "package p\nvar recent=map[string]string{}\n", "helper.go": `package p
func materialize(raw string)string{recent["record"]=raw;return recent["record"]}
`, "caller.go": "package p\n" + imports211 + ")\n" + caller211, "shadow.go": "package p\n" + decl + "\n"})
			if len(s.closedFlowAnalysis211.Witnesses) > 0 {
				t.Fatal("cross-file predeclared/type/function ambiguity was assumed away")
			}
		})
	}
}

func TestV211MapDurableCallerRespectsDeclaredSDKProvenance(t *testing.T) {
	source := strings.ReplaceAll(`package p\n`+imports211+`)\nvar recent=map[string]string{}\nfunc materialize(raw string)string{recent["record"]=raw;return recent["record"]}\n`+caller211, `\n`, "\n")
	for _, tc := range []struct {
		name, mod string
		want      bool
	}{
		{"undeclared syntax only", "", true},
		{"declared reference", "module example\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n", true},
		{"unknown version", "module example\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v9.0.0\n", false},
		{"replaced SDK", "module example\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\nreplace chainmaker.org/chainmaker/contract-sdk-go/v2 => ./untrusted\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"main.go": source}
			if tc.mod != "" {
				files["go.mod"] = tc.mod
			}
			s := flowSnapshot211(t, files)
			if (len(s.closedFlowAnalysis211.Witnesses) > 0) != tc.want {
				t.Fatal("unverified declared SDK accepted as a durable caller")
			}
		})
	}
}
