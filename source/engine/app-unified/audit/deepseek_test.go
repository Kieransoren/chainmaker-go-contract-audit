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

func TestDeepSeekRequestAndCurrencyIsolation(t *testing.T) {
	snapshot := fixture(t, "package p\nimport \"time\"\nfunc f()int64{return time.Now().Unix()}\n", "")
	fact := Scan(snapshot).Findings[0]
	c, err := DeepSeekConfig("unit-test-credential")
	if err != nil || c.Endpoint != "https://api.deepseek.com/chat/completions" {
		t.Fatal(c.Endpoint, err)
	}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "Bearer unit-test-credential" {
			t.Error("auth missing")
		}
		var request struct {
			Model     string
			MaxTokens int `json:"max_tokens"`
			Thinking  map[string]string
			Format    map[string]string `json:"response_format"`
			Messages  []struct{ Content string }
			Tools     interface{}
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil {
			t.Error("bad payload")
			return
		}
		if request.Model != "deepseek-flash" || request.MaxTokens != 1800 || request.Thinking["type"] != "disabled" || request.Format["type"] != "json_object" || request.Tools != nil {
			t.Error("unexpected provider parameters")
		}
		if len(request.Messages) != 2 || request.Messages[0].Content != ExplanationPrompt || strings.Contains(request.Messages[1].Content, "unit-test-credential") {
			t.Error("prompt changed or secret in source input")
		}
		if !strings.Contains(request.Messages[1].Content, `"output_format": "json"`) {
			t.Error("provider JSON mode marker missing")
		}
		output := ModelOutput{[]ModelFinding{{fact.Category, fact.Evidence, "代码说明", "触发条件", "建议待测试"}}}
		json.NewEncoder(w).Encode(map[string]interface{}{"choices": []interface{}{map[string]interface{}{"message": map[string]string{"content": string(JSON(output))}, "finish_reason": "stop"}}, "usage": map[string]int{"prompt_tokens": 1200, "completion_tokens": 600}})
	}))
	defer server.Close()
	c.Endpoint = server.URL
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.go"), snapshot.Manifest.Files[0].Data, 0600)
	store := Store{Root: t.TempDir()}
	r, err := Run(context.Background(), store, Request{Path: dir, Project: "deepseek", Mode: "assist", Model: c})
	if err != nil || calls != 1 || r.AIStatus != "OK" {
		t.Fatal(err, calls, r.AIStatus)
	}
	if r.Usage.CostKnown || r.Usage.CostEstimate != 0 || !r.Usage.CostKnownUSD || r.Usage.CostEstimateUSD != 0.00108 {
		t.Fatal("currency confusion", r.Usage)
	}
	if r.Findings[0].Origin != "RULE" || r.Findings[0].ExplanationCheck.Semantics != "UNREVIEWED" {
		t.Fatal("provider approved its advice")
	}
	if _, err = Run(context.Background(), store, Request{Path: dir, Project: "wrong mode", Mode: "hybrid", Model: c}); err == nil || calls != 1 {
		t.Fatal("unexpected paid discovery request")
	}
	limited := Store{Root: t.TempDir()}
	if err = AtomicWrite(filepath.Join(limited.Root, "budget.json"), JSON(Budget{ReservedUSD: 0.999})); err != nil {
		t.Fatal(err)
	}
	if err = limited.Reserve(c); err == nil {
		t.Fatal("USD soft limit bypassed")
	}
	for _, key := range []string{"", "\ncredential"} {
		if _, err = DeepSeekConfig(key); err == nil {
			t.Fatal("invalid key accepted")
		}
	}
}

func TestDeepSeekFaultDoesNotLeakOrRetry(t *testing.T) {
	for _, failure := range []string{"unauthorized", "missing usage", "negative usage", "truncated"} {
		t.Run(failure, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if failure == "unauthorized" {
					w.WriteHeader(401)
					w.Write([]byte("unit-test-credential confidential error"))
					return
				}
				finish := "stop"
				if failure == "truncated" {
					finish = "length"
				}
				body := map[string]interface{}{"choices": []interface{}{map[string]interface{}{"message": map[string]string{"content": "{\"findings\":[]}"}, "finish_reason": finish}}}
				if failure == "negative usage" {
					body["usage"] = map[string]int{"prompt_tokens": -1, "completion_tokens": 10}
				}
				json.NewEncoder(w).Encode(body)
			}))
			defer server.Close()
			c, _ := DeepSeekConfig("unit-test-credential")
			c.Endpoint = server.URL
			result := Analyze(context.Background(), fixture(t, "package p", ""), nil, c)
			if calls != 1 {
				t.Fatal("automatic retry")
			}
			if result.Err != nil && strings.Contains(result.Err.Error(), "unit-test-credential") {
				t.Fatal("secret leaked")
			}
			if failure == "missing usage" {
				if result.Err != nil || result.Usage.CostKnown || result.Usage.CostKnownUSD || result.Usage.InputTokens != -1 {
					t.Fatal("invented usage", result)
				}
			} else if result.Err == nil {
				t.Fatal("fault accepted")
			}
		})
	}
}
