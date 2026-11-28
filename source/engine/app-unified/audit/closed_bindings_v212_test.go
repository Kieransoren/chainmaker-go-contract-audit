package audit

import (
	"strings"
	"testing"
)

func TestV212UnsupportedBindingsDoNotAcquireHostWithdrawal(t *testing.T) {
	base := strings.ReplaceAll(`package p\n`+imports211+`)\nvar recent=map[string]string{}\nfunc materialize(raw string)string{recent["record"]=raw;return recent["record"]}\n`+caller211, `\n`, "\n")
	env := "package p\nimport(\"os\";\"strings\";\"log\")\nfunc materialize(raw string)string{region:=strings.TrimSpace(os.Getenv(\"ZONE\"));log.Print(region);return raw}\n"
	for _, tc := range []struct {
		name, source string
		want         bool
	}{
		{"valid map", base, true},
		{"valid environment", env, true},
		{"blank persisted value", strings.ReplaceAll(base, "value", "_"), false},
		{"blank error binding", strings.ReplaceAll(base, "err", "_"), false},
		{"unresolved error assignment", strings.Replace(base, "if err:=", "if err=", 1), false},
		{"package error assignment", strings.Replace(base, "if err:=", "if err=", 1) + "\nvar err error\n", false},
		{"redeclare string parameter", strings.ReplaceAll(base, "value", "raw"), false},
		{"string caller return", strings.Replace(base, "func commit(raw string)protogo.Response", "func commit(raw string)string", 1), false},
		{"unresolved caller return", strings.Replace(base, "protogo.Response", "Unknown", 1), false},
		{"wrong imported response", strings.Replace(base, "protogo.Response", "sdk.Response", 1), false},
		{"helper ellipsis", strings.Replace(base, "materialize(raw);", "materialize(raw...);", 1), false},
		{"write ellipsis", strings.Replace(base, "\"record\",value);", "\"record\",value...);", 1), false},
		{"success ellipsis", strings.Replace(base, "sdk.Success([]byte(value))", "sdk.Success([]byte(value)...)", 1), false},
		{"error payload unresolved", strings.Replace(base, "sdk.Error(err.Error())", "sdk.Error(unbound)", 1), false},
		{"error payload missing", strings.Replace(base, "sdk.Error(err.Error())", "sdk.Error()", 1), false},
		{"blank diagnostic binding", strings.ReplaceAll(env, "region", "_"), false},
		{"blank parameter", strings.ReplaceAll(env, "raw", "_"), false},
		{"redeclare diagnostic parameter", strings.ReplaceAll(env, "region", "raw"), false},
		{"log ellipsis", strings.Replace(env, "log.Print(region)", "log.Print(region...)", 1), false},
		{"source ellipsis", strings.Replace(env, "os.Getenv(\"ZONE\")", "os.Getenv(\"ZONE\"...)", 1), false},
		{"trim ellipsis", strings.Replace(env, "strings.TrimSpace(os.Getenv(\"ZONE\"))", "strings.TrimSpace(os.Getenv(\"ZONE\")...)", 1), false},
		{"genuine history retained", strings.Replace(base, `recent["record"]=raw;return recent["record"]`, `previous:=recent["record"];recent["record"]=raw;return previous+raw`, 1), false},
		{"genuine environment retained", strings.Replace(env, "return raw", "return region+raw", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := flowSnapshot211(t, map[string]string{"main.go": tc.source})
			if (len(s.closedFlowAnalysis211.Witnesses) > 0) != tc.want {
				t.Fatalf("closed grammar witness=%d want %t; unsupported forms must stay unknown", len(s.closedFlowAnalysis211.Witnesses), tc.want)
			}
		})
	}
}

func TestV212ProofGrammarVersionCannotBeRebound(t *testing.T) {
	source := strings.ReplaceAll(`package p\n`+imports211+`)\nvar recent=map[string]string{}\nfunc materialize(raw string)string{recent["record"]=raw;return recent["record"]}\n`+caller211, `\n`, "\n")
	s := flowSnapshot211(t, map[string]string{"main.go": source})
	f := flowFinding211(t, s, "main.go", `recent["record"]=raw`, "CM-G03")
	if w := closedFlowFor211(s, f); w == nil || w.Policy != ClosedFlowPolicy212 {
		t.Fatal("new source witness missing/version wrong")
	}
	s.legacyClosedBindings212 = true
	if closedFlowFor211(s, f) != nil {
		t.Fatal("new proof accepted under old grammar")
	}
	s.closedFlowAnalysis211 = buildClosedFlows211(s)
	if w := closedFlowFor211(s, f); w == nil || w.Policy != ClosedFlowPolicy211 {
		t.Fatal("old grammar proof not reproducible")
	}
	s.legacyClosedBindings212 = false
	if closedFlowFor211(s, f) != nil {
		t.Fatal("old proof accepted under new grammar")
	}
}

func TestV212PrivateLegacyPreservesOriginal211MalformedCounterexample(t *testing.T) {
	source := strings.ReplaceAll(`package p\n`+imports211+`)\nvar recent=map[string]string{}\nfunc materialize(raw string)string{recent["record"]=raw;return recent["record"]}\n`+strings.Replace(caller211, "if err:=", "if err=", 1), `\n`, "\n")
	s := flowSnapshot211(t, map[string]string{"main.go": source})
	if len(s.closedFlowAnalysis211.Witnesses) != 0 {
		t.Fatal("unsupported new grammar acquired proof")
	}
	s.legacyClosedBindings212 = true
	s.closedFlowAnalysis211 = buildClosedFlows211(s)
	if len(s.closedFlowAnalysis211.Witnesses) != 1 {
		t.Fatal("private old semantics not preserved for regression")
	}
}
