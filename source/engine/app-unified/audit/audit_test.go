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
	"time"
)

func fixture(t *testing.T, source, policy string) Snapshot {
	t.Helper()
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "main.go"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	if policy != "" {
		os.WriteFile(filepath.Join(d, "audit-policy.json"), []byte(policy), 0600)
	}
	s, e := SnapshotDir(d)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func TestRulesEvidenceAndFalsePositives(t *testing.T) {
	cases := []struct {
		name, source, policy, cat string
		count                     int
	}{
		{"time alias", `package p; import clock "time"; func f(){ _=clock.Now() }`, "", "CM-G01", 1},
		{"shadow", `package p; import "time"; func f(){ time:=struct{Now func()}{func(){}};time.Now() }`, "", "CM-G01", 0},
		{"comment", `package p; func f(){ /* time.Now() */ _="time.Now()" }`, "", "CM-G01", 0},
		{"network", `package p; import "net/http";func f(){_,_=http.Get("https://example.invalid")}`, "", "CM-G02", 1},
		{"global write", `package p;var count int;func f(){count++}`, "", "CM-G03", 1},
		{"global read", `package p;var count int;func f(){_=count}`, "", "CM-G03", 0},
		{"local shadow", `package p;var count int;func f(){count:=0;count++}`, "", "CM-G03", 0},
		{"state ignored", `package p;import "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";func f(){_=sdk.Instance.PutState("a","b","c")}`, "", "CM-G04", 1},
		{"state handled", `package p;import "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";func f()error{return sdk.Instance.PutState("a","b","c")}`, "", "CM-G04", 0},
		{"parse discarded", `package p;import "strconv";func f(){n,_:=strconv.Atoi("x");_=n}`, "", "CM-G05", 1},
		{"policy missing guard", `package p;import "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";func f()error{return sdk.Instance.DelState("a","b")}`, `{"protected_methods":{"f":"guard"}}`, "CM-G06", 1},
		{"policy first guard", `package p;import "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";func f()error{if err:=guard();err!=nil{return err};return sdk.Instance.DelState("a","b")}`, `{"protected_methods":{"f":"guard"}}`, "CM-G06", 0},
		{"guard after write", `package p;import "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";func f()error{_=sdk.Instance.DelState("a","b");if err:=guard();err!=nil{return err};return nil}`, `{"protected_methods":{"f":"guard"}}`, "CM-G06", 1},
		{"fake guard name", `package p;import "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";func f()error{guard();return sdk.Instance.DelState("a","b")}`, `{"protected_methods":{"f":"guard"}}`, "CM-G06", 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := fixture(t, c.source, c.policy)
			r := Scan(s)
			got := 0
			for _, f := range r.Findings {
				if err := ValidateEvidence(s, f.Evidence); err != nil {
					t.Fatal(err)
				}
				if f.Category == c.cat {
					got++
				}
			}
			if got != c.count {
				t.Fatalf("%s got %d want %d: %+v", c.cat, got, c.count, r.Findings)
			}
		})
	}
}
func TestInputBoundaries(t *testing.T) {
	for _, p := range []string{"../secret", "/etc/passwd", "a/../b", "C:/x", "a\\b", "a/.env", "a//b"} {
		if SafeRelative(p) {
			t.Fatal(p)
		}
	}
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "main.go"), []byte("package p"), 0600)
	os.WriteFile(filepath.Join(d, "secret.key"), []byte("private"), 0600)
	s, e := SnapshotDir(d)
	if e != nil || len(s.Manifest.Files) != 1 {
		t.Fatalf("secret exclusion %v", e)
	}
	before := s.Digest
	os.WriteFile(filepath.Join(d, "main.go"), []byte("package p\n"), 0600)
	s, e = SnapshotDir(d)
	if e != nil || s.Digest == before {
		t.Fatal("byte change not hashed")
	}
	if e = os.Symlink("main.go", filepath.Join(d, "link.go")); e == nil {
		if _, e = SnapshotDir(d); e == nil {
			t.Fatal("accepted symlink")
		}
	}
}
func TestModelRejectsFabricatedEvidence(t *testing.T) {
	s := fixture(t, "package p\nfunc f(){_=\"中文\"}\n", "")
	e := Evidence{"main.go", 0, 7, 1, 1, "package"}
	if ValidateEvidence(s, e) != nil {
		t.Fatal("valid evidence rejected")
	}
	e.Quote = "invented"
	valid, ds := ValidateModel(s, ModelOutput{Findings: []ModelFinding{{"CM-G01", e, "r", "p", "s"}}})
	if len(valid) != 0 || len(ds) != 1 {
		t.Fatal("fabrication accepted")
	}
}

func TestLocalContextLimitRejectsBeforeRequest(t *testing.T) {
	s := fixture(t, "package p\nvar x = 1", "")
	c, err := LocalModelConfig("qwen2.5-coder:1.5b")
	if err != nil {
		t.Fatal(err)
	}
	c.InputByteLimit = 1
	r := Analyze(context.Background(), s, nil, c)
	if r.Err == nil || r.Usage.Requests != 0 || !strings.Contains(r.Err.Error(), "MODEL_CONTEXT_LIMIT") {
		t.Fatal("oversize local input was sent")
	}
}

func TestModelOpinionPreservesRuleGuidance(t *testing.T) {
	snapshot := fixture(t, "package p\nimport \"time\"\nfunc f(){_=time.Now()}\n", "")
	directory := t.TempDir()
	os.WriteFile(filepath.Join(directory, "main.go"), snapshot.Manifest.Files[0].Data, 0600)
	expected := Scan(snapshot).Findings[0]
	r, err := Run(context.Background(), Store{Root: t.TempDir()}, Request{Path: directory, Project: "guidance", Mode: "hybrid", Model: ModelConfig{Kind: "mock"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || r.Findings[0].Reason != expected.Reason || r.Findings[0].Suggestion != expected.Suggestion || r.Findings[0].ModelExplanation == nil {
		t.Fatal("model opinion replaced rule guidance")
	}
}

func TestStructuredLocalRequestIndexesOriginalBytes(t *testing.T) {
	s := fixture(t, "package p\r\n\r\nfunc f(){_=\"中文\"}\r\n", "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var payload struct {
			ResponseFormat map[string]interface{} `json:"response_format"`
			Messages       []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		if payload.ResponseFormat["type"] != "json_schema" {
			t.Error("missing schema")
		}
		var input struct {
			Lines []Evidence  `json:"source_lines"`
			Facts interface{} `json:"rule_facts"`
		}
		if err := json.Unmarshal([]byte(payload.Messages[1].Content), &input); err != nil {
			t.Error(err)
		}
		if len(input.Lines) != 2 || input.Facts != nil {
			t.Error("line index pruned or pure-model facts leaked")
		}
		for _, evidence := range input.Lines {
			if err := ValidateEvidence(s, evidence); err != nil {
				t.Error(err)
			}
		}
		json.NewEncoder(w).Encode(map[string]interface{}{"choices": []interface{}{map[string]interface{}{"message": map[string]string{"content": `{"findings":[]}`}, "finish_reason": "stop"}}})
	}))
	defer server.Close()
	c, _ := LocalModelConfig("qwen2.5-coder:1.5b")
	c.Endpoint = server.URL
	r := Analyze(context.Background(), s, nil, c)
	if r.Err != nil {
		t.Fatal(r.Err)
	}
}
func TestHTTPModelFaults(t *testing.T) {
	s := fixture(t, "package p", "")
	for _, kind := range []string{"ok", "badjson", "fabricated", "timeout", "rate", "redirect", "truncated"} {
		t.Run(kind, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer test-only" {
					t.Error("missing auth")
				}
				switch kind {
				case "timeout":
					time.Sleep(50 * time.Millisecond)
				case "rate":
					w.WriteHeader(429)
					return
				case "redirect":
					http.Redirect(w, r, "https://example.invalid", 302)
					return
				}
				content := `{"findings":[]}`
				if kind == "badjson" {
					content = "oops"
				}
				if kind == "fabricated" {
					content = `{"findings":[{"category":"CM-G01","evidence":{"file":"secret.key","start_byte":0,"end_byte":1,"start_line":1,"end_line":1,"quote":"x"},"reason":"r","preconditions":"p","suggestion":"s"}]}`
				}
				finish := "stop"
				if kind == "truncated" {
					finish = "length"
				}
				json.NewEncoder(w).Encode(map[string]interface{}{"choices": []interface{}{map[string]interface{}{"message": map[string]string{"content": content}, "finish_reason": finish}}, "usage": map[string]int{"prompt_tokens": 10, "completion_tokens": 2}})
			}))
			defer server.Close()
			timeout := time.Second
			if kind == "timeout" {
				timeout = 10 * time.Millisecond
			}
			res := Analyze(context.Background(), s, nil, ModelConfig{Kind: "live", Endpoint: server.URL, Model: "test", Key: "test-only", AllowLive: true, Timeout: timeout})
			if kind == "ok" || kind == "fabricated" {
				if res.Err != nil {
					t.Fatal(res.Err)
				}
				if kind == "fabricated" {
					valid, ds := ValidateModel(s, res.Output)
					if len(valid) != 0 || len(ds) != 1 {
						t.Fatal("invalid quote accepted")
					}
				}
			} else if res.Err == nil {
				t.Fatal("fault reported as success")
			}
			if kind == "truncated" && (res.Usage.InputTokens != 10 || res.Usage.OutputTokens != 2) {
				t.Fatal("truncated response lost supplied token usage")
			}
		})
	}
	res := Analyze(context.Background(), s, nil, ModelConfig{Kind: "live"})
	if res.Err == nil || res.Usage.Requests != 0 {
		t.Fatal("unauthorized live call")
	}
}
func TestReportVersionsAnchorsAndTampering(t *testing.T) {
	input := t.TempDir()
	os.WriteFile(filepath.Join(input, "main.go"), []byte("package p; import \"time\";func f(){_=time.Now()}"), 0600)
	store := Store{Root: filepath.Join(t.TempDir(), "runs")}
	r, err := Run(context.Background(), store, Request{Path: input, Project: "test", Mode: "hybrid", Model: ModelConfig{Kind: "mock"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.AIStatus != "MOCK" || r.Gate != "REVIEW_REQUIRED" {
		t.Fatal("mock falsely passed")
	}
	if r.Findings[0].Origin != "RULE" {
		t.Fatal("mock claimed independent LLM evidence")
	}
	_, raw, err := store.Load(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	ledger := MockLedger{Path: filepath.Join(t.TempDir(), "ledger.json")}
	receipt, err := Submit(context.Background(), store, r.ID, ledger)
	if err != nil || receipt.Status != "MOCK_CONFIRMED" {
		t.Fatalf("receipt %+v %v", receipt, err)
	}
	for i := 0; i < 2; i++ {
		v := Verify(context.Background(), raw, r.ID, ledger)
		if v.Status != "MOCK_MATCH" {
			t.Fatal(v)
		}
	}
	tampered := append([]byte(" "), raw...)
	if v := Verify(context.Background(), tampered, r.ID, ledger); v.Status != "MISMATCH" {
		t.Fatal(v)
	}
	newer, err := store.Review(r.ID, r.Findings[0].ID, "DISMISSED", "reviewed business context")
	if err != nil {
		t.Fatal(err)
	}
	if newer.ID == r.ID || newer.Supersedes != r.ID {
		t.Fatal("revision not independent")
	}
	_, original, _ := store.Load(r.ID)
	if string(raw) != string(original) {
		t.Fatal("old frozen report modified")
	}
	if _, _, err := store.Load("../x"); err == nil {
		t.Fatal("path traversal")
	}
}
