package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func inputConfig210() ModelConfig {
	c, _ := DeepSeekConfig("test-input-credential")
	c.Endpoint = "http://127.0.0.1/model"
	c.ProviderLabel = "LOCAL_INPUT_TEST_NOT_LLM"
	c.InputByteLimit = 48000
	return c
}

func TestV210RejectsDuplicateAndExcessivelyDeepInputs(t *testing.T) {
	cases := []struct{ raw, want string }{
		{`{"source":"package p","source":"different"}`, "MODEL_INPUT_DUPLICATE_KEY"},
		{`{"business_policy":{"protected_methods":{}},"business_policy":{"protected_methods":{"ground_truth":"guard"}}}`, "MODEL_INPUT_DUPLICATE_KEY"},
		{strings.Repeat(`[`, 66) + `"text"` + strings.Repeat(`]`, 66), "MODEL_INPUT_STRUCTURE_LIMIT"},
		{`{"business_policy":{"numeric_ranges":{"x":{"min":1,"max":2,"min":3}}}}`, "MODEL_INPUT_DUPLICATE_KEY"},
	}
	for _, tc := range cases {
		t.Run(tc.want+tc.raw[:1], func(t *testing.T) {
			old := http.DefaultTransport
			defer func() { http.DefaultTransport = old }()
			calls := 0
			http.DefaultTransport = roundTrip209(func(*http.Request) (*http.Response, error) { calls++; return nil, nil })
			var out ModelOutput
			u, err := callQualityJSON(context.Background(), inputConfig210(), "Return JSON", json.RawMessage(tc.raw), &out)
			if err == nil || err.Error() != tc.want || calls != 0 || u.Requests != 0 {
				t.Fatalf("invalid structure leaked: %v", err)
			}
		})
	}
}

func TestV210InputGuardIsRequestLocalAndKeepsSourceAsData(t *testing.T) {
	accepted := []string{
		`{"source":"{\"private_labels\":true}"}`,
		`{"files":[{"source":"// expected_categories: text\npackage p"}],"candidate":{"reason":"defect_present is an identifier"}}`,
		`{"business_policy":{"protected_methods":{"expected_categories":"guard"},"numeric_ranges":{"defect_present":{"min":1,"max":90}}}}`,
	}
	rejected := []string{
		`{"nested":{"business_policy":{"protected_methods":{"expected_categories":"guard"}}}}`,
		`[{"business_policy":{"protected_methods":{"expected_categories":"guard"}}}]`,
		`{"business_policy":{"protected_methods":[{"expected_categories":"guard"}]}}`,
		`{"business_policy":{"caller_requirements":{"expected_categories":{"match":"all","ground_truth":true}}}}`,
		`{"business_policy":{"replay_protection":{"expected_categories":{"identifier_parameter":"nonce","label_basis":"private"}}}}`,
	}
	var wg sync.WaitGroup
	for n := 0; n < 4; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				for _, raw := range accepted {
					if err := validateModelInput210([]byte(raw)); err != nil {
						t.Errorf("accepted source data rejected: %v", err)
					}
				}
				for _, raw := range rejected {
					if err := validateModelInput210([]byte(raw)); err == nil || err.Error() != "PRIVATE_LABEL_FIELD_REJECTED" {
						t.Errorf("metadata accepted: %v", err)
					}
				}
			}
		}()
	}
	wg.Wait()
}

func TestV210LegacyInputPolicyRemainsAvailableOffline(t *testing.T) {
	c := inputConfig210()
	c.structuredInput210 = false
	var output ModelOutput
	u, err := callQualityJSON(context.Background(), c, "Return JSON", map[string]string{"source": "package p // expected_categories"}, &output)
	if err == nil || err.Error() != "PRIVATE_LABEL_FIELD_REJECTED" || u.Requests != 0 {
		t.Fatal("legacy209 input policy changed")
	}
}

func BenchmarkV210InputGuard(b *testing.B) {
	raw, _ := json.Marshal(map[string]interface{}{"files": []map[string]string{{"path": "main.go", "source": "package p\n" + strings.Repeat("// ordinary complete source line\n", 800)}}, "business_policy": Policy{Protected: map[string]string{"put": "guard"}}})
	b.Run("frozen209-substrings", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for _, marker := range []string{"expected_categories", "defect_present", "policy_violation", "label_basis", "label_matches_observation"} {
				if bytes.Contains(raw, []byte(marker)) {
					b.Fatal("unexpected label")
				}
			}
		}
	})
	b.Run("structured210", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if e := validateModelInput210(raw); e != nil {
				b.Fatal(e)
			}
		}
	})
}

func TestV210PreservesLegitimateSourceAndPolicySymbols(t *testing.T) {
	markers := []string{"expected_categories", "defect_present", "policy_violation", "label_basis", "label_matches_observation", "private_labels", "label_provenance", "ground_truth", "expected_findings"}
	for _, marker := range markers {
		t.Run(marker, func(t *testing.T) {
			source := "package contract\n// " + marker + " is an ordinary source identifier\nconst " + marker + " = `" + `{"expected_categories":["text stored by contract"]}` + "`\n"
			input := map[string]interface{}{"files": []map[string]string{{"path": "main.go", "source": source}}, "business_policy": Policy{Protected: map[string]string{marker: "guard"}, Numeric: map[string]Range{marker: {Min: 1, Max: 90}}, Callers: map[string]CallerRequirement{marker: {Organization: "org1", Match: "all"}}, Replays: map[string]ReplayRequirement{marker: {Identifier: "nonce", Namespace: "seen"}}}}
			original, _ := json.Marshal(input)
			calls, hashes := 0, 0
			old := http.DefaultTransport
			defer func() { http.DefaultTransport = old }()
			http.DefaultTransport = roundTrip209(func(q *http.Request) (*http.Response, error) {
				calls++
				body, e := io.ReadAll(q.Body)
				q.Body.Close()
				if e != nil {
					t.Fatal(e)
				}
				var request struct {
					Messages []struct{ Role, Content string }
				}
				if json.Unmarshal(body, &request) != nil || len(request.Messages) != 2 || !bytes.Equal([]byte(request.Messages[1].Content), original) {
					t.Fatal("complete source bytes changed")
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(successEnvelope209)), Request: q}, nil
			})
			ctx := context.WithValue(context.Background(), qualityRequestHashKey{}, func(string) { hashes++ })
			var output ModelOutput
			u, e := callQualityJSON(ctx, inputConfig210(), "Return JSON", input, &output)
			if e != nil || calls != 1 || hashes != 1 || u.Requests != 1 {
				t.Fatalf("legitimate complete source refused: error=%v calls=%d hashes=%d", e, calls, hashes)
			}
		})
	}
}

func TestV210RejectsPrivateMetadataBeforeSideEffects(t *testing.T) {
	cases := []string{
		`{"expected_categories":["CM-G01"]}`,
		`{"files":[{"source":"package p","defect_present":true}]}`,
		`{"nested":[{"x":{"policy_violation":true}}]}`,
		`{"label_basis":"audit label"}`,
		`{"label_matches_observation":true}`,
		`{"private_labels":{"anything":true}}`,
		`{"label_provenance":"synthetic"}`,
		`{"ground_truth":[]}`,
		`{"expected_findings":[]}`,
		`{"EXPECTED_CATEGORIES":[]}`,
		`{"\u0065xpected_categories":[]}`,
		`{"protected_methods":{"expected_categories":"CM-G01"}}`,
		`{"business_policy":{"numeric_ranges":{"expected_categories":{"label_basis":"secret"}}}}`,
		`{"business_policy":{"protected_methods":{"expected_categories":["CM-G01"]}}}`,
		`{"business_policy":{"expected_categories":[]}}`,
		`{"business_policy":{"numeric_ranges":{"x":{"min":1,"max":9,"private_labels":true}}}}`,
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			old := http.DefaultTransport
			defer func() { http.DefaultTransport = old }()
			calls, hashes := 0, 0
			http.DefaultTransport = roundTrip209(func(*http.Request) (*http.Response, error) {
				calls++
				t.Fatal("metadata reached model transport")
				return nil, nil
			})
			ctx := context.WithValue(context.Background(), qualityRequestHashKey{}, func(string) { hashes++ })
			var output ModelOutput
			u, e := callQualityJSON(ctx, inputConfig210(), "Return JSON", json.RawMessage(raw), &output)
			if e == nil || e.Error() != "PRIVATE_LABEL_FIELD_REJECTED" || calls != 0 || hashes != 0 || u.Requests != 0 {
				t.Fatalf("private metadata not blocked: %v", e)
			}
		})
	}
}
