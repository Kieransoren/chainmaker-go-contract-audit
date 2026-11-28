package audit

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestR75CountsRenderedPromptAndReservesOutputBeforeDispatch(t *testing.T) {
	var generated int32
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/apply-template":
			var req struct {
				Messages []map[string]string `json:"messages"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Messages) != 2 || req.Messages[0]["content"] != "audit" {
				t.Error("preflight did not receive the chat payload", err)
			}
			w.Write([]byte(`{"prompt":"rendered"}`))
		case "/tokenize":
			var req map[string]interface{}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req["content"] != "rendered" {
				t.Error("preflight did not count rendered text", err)
			}
			json.NewEncoder(w).Encode(map[string]interface{}{"tokens": make([]int, 350)})
		case "/v1/chat/completions":
			atomic.AddInt32(&generated, 1)
			w.Write([]byte(`{"choices":[{"message":{"content":"{\"findings\":[]}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":350,"completion_tokens":8}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer fixture.Close()
	c := qualityTestConfig()
	c.ProviderLabel = "ollama-local"
	c.Endpoint = fixture.URL + "/v1/chat/completions"
	c.LocalContextTokens = 1024
	c.MaxOutputTokens = 650
	var out ModelOutput
	usage, err := callQualityJSON(context.Background(), c, "audit", map[string]string{"source": "fixture"}, &out)
	if !errors.Is(err, localContextExceeded) || usage.Requests != 0 || usage.ContextBudget == nil ||
		usage.ContextBudget.PromptTokens != 350 || !usage.CostKnownUSD || atomic.LoadInt32(&generated) != 0 {
		t.Fatalf("over-budget prompt dispatched or proof missing: %v %+v", err, usage)
	}
	c.MaxOutputTokens = 620
	usage, err = callQualityJSON(context.Background(), c, "audit", map[string]string{"source": "fixture"}, &out)
	if err != nil || usage.Requests != 1 || usage.ContextBudget == nil || usage.ContextBudget.OutputTokens != 620 || atomic.LoadInt32(&generated) != 1 {
		t.Fatalf("fitting request or metering proof missing: %v %+v", err, usage)
	}
}

func TestR75ContextMeterHonorsLoopbackAndExplicitConfiguration(t *testing.T) {
	c := qualityTestConfig()
	c.LocalContextTokens = 20480
	c.Endpoint = "https://example.com/v1/chat/completions"
	c.ProviderLabel = "ollama-local"
	if _, err := measureLocalContext(context.Background(), c, []byte(`{}`), 1800); err == nil || err.Error() != "LOCAL_TOKEN_METADATA_REQUIRES_LOOPBACK" {
		t.Fatal("non-loopback endpoint was admitted")
	}
	t.Setenv("AUDIT_LOCAL_CONTEXT_TOKENS", "bad")
	if _, err := LocalModelConfig("qwen2.5-coder:7b"); err == nil {
		t.Fatal("invalid local context was silently accepted")
	}
	t.Setenv("AUDIT_LOCAL_CONTEXT_TOKENS", "20480")
	if configured, err := LocalModelConfig("qwen2.5-coder:7b"); err != nil || configured.LocalContextTokens != 20480 {
		t.Fatal("normal CLI/Web configuration did not carry the explicit context")
	}
}

func TestR75CommentPrefixDoesNotAssignEvidenceIDs(t *testing.T) {
	const raw = "/* file note\nwhole comment */\npackage fixture\n// Declaration context\nvar state int // code followed by note\n"
	source := Snapshot{Manifest: Manifest{Files: []File{{Path: "base.go", Data: []byte(raw)}}}}
	packets := planScopedDiscoveryPolicy(source, SDKReference{}, true, true, true)
	if len(packets) != 1 {
		t.Fatal("small source did not fit one packet")
	}
	p := packets[0]
	input, anchors := indexedDiscoveryInput(p)
	if len(anchors) != 2 || anchors[0].StartLine != 3 || anchors[1].StartLine != 5 || strings.Contains(scopedPacketPrompt(p), `"evidence_id":1`) {
		t.Fatalf("comment received an ID or the prompt still hardcodes an ID: %+v", anchors)
	}
	var restored strings.Builder
	for _, span := range input.Primary {
		for _, line := range strings.SplitAfter(span.NumberedSource, "\n") {
			_, text, _ := strings.Cut(line, "\t")
			restored.WriteString(text)
		}
	}
	if restored.String() != raw {
		t.Fatal("comment was removed from source context")
	}
}

func TestR75MeteredReviewSplitsOnlyUndispatchedInput(t *testing.T) {
	for _, mode := range []string{"split", "provider refusal", "incomplete split"} {
		t.Run(mode, func(t *testing.T) {
			candidates := []map[string]interface{}{{"candidate_id": "first"}, {"candidate_id": "second"}}
			data := map[string]interface{}{"candidates": candidates, "sdk_reference": "verified", "source_example": "preserved"}
			config := qualityTestConfig()
			config.LocalContextTokens = 20480
			var sizes []int
			s := unifiedSession{packageContext: true, store: Store{Root: t.TempDir()}, q: Request{Model: config},
				r: Report{RulesetVersion: RuleVersion, Quality: &QualityReport{}},
				caller: func(_ context.Context, _ ModelConfig, _ string, input, output interface{}) (Usage, error) {
					packet := input.(map[string]interface{})
					if packet["source_example"] != "preserved" || packet["sdk_reference"] != "verified" {
						t.Fatal("split dropped shared evidence")
					}
					items := packet["candidates"].([]map[string]interface{})
					sizes = append(sizes, len(items))
					if len(items) == 2 {
						if mode == "provider refusal" {
							return Usage{Requests: 1, InputTokens: -1}, localContextExceeded
						}
						return Usage{CostKnownUSD: true}, localContextExceeded
					}
					id := items[0]["candidate_id"].(string)
					if mode == "incomplete split" && id == "second" {
						id = "first"
					}
					output.(*ReviewOutput).Decisions = []ReviewDecision{{ID: id, Disposition: "unresolved"}}
					return Usage{Requests: 1, InputTokens: 10, OutputTokens: 2, CostKnownUSD: true}, nil
				}}
			var out ReviewOutput
			err := s.dispatchCandidateReview(context.Background(), "review", data, candidates, &out)
			switch mode {
			case "split":
				if err != nil || len(sizes) != 3 || sizes[0] != 2 || sizes[1] != 1 || sizes[2] != 1 ||
					!reviewPacketCoverage(candidates, out) || s.r.Usage.Requests != 2 {
					t.Fatalf("wrong split coverage, usage or schedule: %v %v %+v", err, sizes, out.Decisions)
				}
			case "provider refusal":
				if err == nil || len(sizes) != 1 || len(out.Decisions) != 0 {
					t.Fatal("sent generation was retried")
				}
			case "incomplete split":
				if err == nil || len(sizes) != 3 || len(out.Decisions) != 0 {
					t.Fatal("partial or incorrectly bound review was applied")
				}
			}
		})
	}
}
