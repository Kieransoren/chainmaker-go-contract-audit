package audit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuardPreparationAndBypassBoundaries(t *testing.T) {
	for _, c := range []struct {
		name, body string
		want       int
	}{
		{"args before guard", `args:=sdk.Instance.GetArgs();_=args; if err:=guard();err!=nil{return err};return sdk.Instance.DelState("a","b")`, 0},
		{"local declarations", `const field="b";var value="x";_=value; if err:=guard();err!=nil{return err};return sdk.Instance.DelState("a",field)`, 0},
		{"read before guard", `owner,e:=sdk.Instance.GetState("a","b");_=owner;_=e;if err:=guard();err!=nil{return err};return sdk.Instance.DelState("a","b")`, 0},
		{"unknown helper before guard", `_=readHelper();if err:=guard();err!=nil{return err};return sdk.Instance.DelState("a","b")`, 1},
		{"state write before guard", `_=sdk.Instance.DelState("a","b");if err:=guard();err!=nil{return err};return nil`, 1},
		{"nested write argument", `x:=sdk.Instance.GetState("a",sdk.Instance.DelState("a","b"));_=x;if err:=guard();err!=nil{return err};return nil`, 1},
		{"deferred write", `defer sdk.Instance.DelState("a","b");if err:=guard();err!=nil{return err};return nil`, 1},
		{"branch before guard", `if flag{_=sdk.Instance.DelState("a","b")};if err:=guard();err!=nil{return err};return nil`, 1},
		{"guard in conditional branch", `if flag{if err:=guard();err!=nil{return err}};return sdk.Instance.DelState("a","b")`, 1},
		{"shadowed guard", `guard:=func()error{return nil};if err:=guard();err!=nil{return err};return sdk.Instance.DelState("a","b")`, 1},
		{"shadowed nil", `nil:=otherError;if err:=guard();err!=nil{return err};return sdk.Instance.DelState("a","b")`, 1},
		{"write inside rejection return", `if err:=guard();err!=nil{return sdk.Instance.DelState("a","b")};return sdk.Instance.DelState("a","b")`, 1},
		{"unknown rejection return", `if err:=guard();err!=nil{return writeHelper()};return sdk.Instance.DelState("a","b")`, 1},
		{"effectful guard argument", `if err:=guard(sdk.Instance.DelState("a","b"));err!=nil{return err};return nil`, 1},
		{"reversed check", `if err:=guard();err==nil{return err};return sdk.Instance.DelState("a","b")`, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := fixture(t, `package p;import "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";func f()error{`+c.body+`}`, `{"protected_methods":{"f":"guard"}}`)
			got := 0
			for _, f := range Scan(s).Findings {
				if f.Category == "CM-G06" {
					got++
				}
			}
			if got != c.want {
				t.Fatalf("got %d want %d", got, c.want)
			}
		})
	}
}

func TestAssistCannotAddOrChangeRuleFindings(t *testing.T) {
	s := fixture(t, "package p\nimport \"time\"\nfunc f(){_=time.Now()}\n", "")
	baseline := Scan(s).Findings
	for _, kind := range []string{"exact", "expanded", "wrong-category", "duplicate", "empty", "invented"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				var request struct {
					Messages []struct {
						Content string `json:"content"`
					} `json:"messages"`
				}
				if json.NewDecoder(r.Body).Decode(&request) != nil || len(request.Messages) != 2 || request.Messages[0].Content != ExplanationPrompt {
					t.Error("wrong explanation prompt")
				}
				var input map[string]json.RawMessage
				json.Unmarshal([]byte(request.Messages[1].Content), &input)
				if len(input["rule_facts"]) == 0 || string(input["source_lines"]) != "null" {
					t.Error("unexpected explanation input")
				}
				m := ModelFinding{baseline[0].Category, baseline[0].Evidence, "AI 解释", "业务前提", "AI 建议"}
				switch kind {
				case "expanded":
					m.Evidence = Evidence{"main.go", len("package p\nimport \"time\"\n"), len(s.Manifest.Files[0].Data) - 1, 3, 3, "func f(){_=time.Now()}"}
				case "wrong-category":
					m.Category = "CM-G03"
				case "invented":
					m.Evidence.Quote = "fabricated"
				}
				items := []ModelFinding{m}
				if kind == "empty" {
					items = []ModelFinding{}
				}
				if kind == "duplicate" {
					items = append(items, m)
				}
				json.NewEncoder(w).Encode(map[string]interface{}{"choices": []interface{}{map[string]interface{}{"message": map[string]string{"content": string(JSON(ModelOutput{items}))}, "finish_reason": "stop"}}})
			}))
			defer server.Close()
			dir := t.TempDir()
			os.WriteFile(filepath.Join(dir, "main.go"), s.Manifest.Files[0].Data, 0600)
			r, e := Run(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "assist", Mode: "assist", Model: ModelConfig{Kind: "live", Endpoint: server.URL, Model: "test", Key: "local", AllowLive: true, PriceSource: "unit-test local service"}})
			if e != nil || calls != 1 || len(r.Findings) != 1 {
				t.Fatal(r, e, calls)
			}
			f := r.Findings[0]
			want := baseline[0]
			if f.ID != want.ID || f.Origin != "RULE" || f.Evidence != want.Evidence || f.Reason != want.Reason || f.Severity != want.Severity || f.Suggestion != want.Suggestion {
				t.Fatal("model changed rule finding")
			}
			if kind == "exact" {
				if f.ModelExplanation == nil || len(r.Diagnostics) != 0 {
					t.Fatal(r.Diagnostics)
				}
			} else if r.AnalysisStatus != "PARTIAL" {
				t.Fatal("invalid/incomplete explanation passed", r)
			}
		})
	}
}

func TestAssistWithoutRuleFindingsMakesNoRequest(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	defer server.Close()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package p;func f(){}"), 0600)
	r, e := Run(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "no facts", Mode: "assist", Model: ModelConfig{Kind: "live", Endpoint: server.URL, Model: "test", Key: "local", AllowLive: true, PriceSource: "unit-test"}})
	if e != nil || calls != 0 || r.Usage.Requests != 0 || r.AIStatus != "SKIPPED_NO_RULE_FINDINGS" || strings.Contains(r.AnalysisStatus, "INCOMPLETE") {
		t.Fatal(r, e, calls)
	}
}
