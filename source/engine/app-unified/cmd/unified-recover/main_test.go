package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"byns/audit/audit"
)

type localTransport func(*http.Request) (*http.Response, error)

func (f localTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestV197RecoveryTransportNeverResendsPrefixOrUnknownOutcome(t *testing.T) {
	for _, scenario := range []string{"valid", "prefix_changed", "wrong_witness", "network_unknown", "malformed_http_body", "extra_request"} {
		t.Run(scenario, func(t *testing.T) {
			key := "synthetic-offline-key"
			prefixBody := []byte(`{"original":"immutable"}`)
			call := audit.QualityCall{RequestSHA: audit.Hash(prefixBody), RawOutput: `{"decisions":[]}`, Usage: audit.Usage{CostKnownUSD: true, Requests: 1}}
			realCalls := 0
			transport := &recoveryTransport{prefix: []audit.QualityCall{call}, source: strings.Repeat("a", 64), failure: "REVIEW_UNEXPECTED_PATCH", directory: t.TempDir(), key: key, base: localTransport(func(r *http.Request) (*http.Response, error) {
				realCalls++
				if scenario == "network_unknown" {
					return nil, fmt.Errorf("synthetic unknown outcome")
				}
				content := `{"choices":[]}`
				if scenario == "malformed_http_body" {
					content = "not JSON " + key
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(content)), Header: make(http.Header), Request: r}, nil
			})}
			request := func(body []byte) *http.Request {
				r, _ := http.NewRequest("POST", "https://api.deepseek.com/chat/completions", bytes.NewReader(body))
				r.Header.Set("Authorization", "Bearer "+key)
				return r
			}
			if scenario == "prefix_changed" {
				prefixBody = []byte(`{"changed":true}`)
			}
			response, e := transport.RoundTrip(request(prefixBody))
			if response != nil {
				response.Body.Close()
			}
			if scenario == "prefix_changed" {
				if e == nil || realCalls != 0 {
					t.Fatal("mismatched prefix reached network")
				}
				return
			}
			if e != nil || realCalls != 0 {
				t.Fatal("recorded prefix billed", e)
			}
			w := audit.ReviewBindingRecoveryWitness197{Policy: audit.ReviewBindingRecoveryPolicy197, Actor: "HOST_SOURCE_VERIFIER", SourceDigest: transport.source, Error: transport.failure, RequestSHA: call.RequestSHA, ResponseSHA: audit.Hash([]byte(call.RawOutput)), CandidateIDs: []string{"candidate-0001"}}
			if scenario == "wrong_witness" {
				w.ResponseSHA = "wrong"
			}
			data := audit.JSON(map[string]interface{}{"decision_binding_recovery": w, "candidates": []map[string]string{{"candidate_id": "candidate-0001"}}})
			body := audit.JSON(map[string]interface{}{"model": "deepseek-flash", "max_tokens": 1800, "messages": []map[string]string{{"content": "read-only recovery"}, {"content": string(data)}}})
			response, e = transport.RoundTrip(request(body))
			if response != nil {
				response.Body.Close()
			}
			if scenario == "wrong_witness" {
				if e == nil || realCalls != 0 {
					t.Fatal("bad witness reached network")
				}
				return
			}
			if realCalls != 1 {
				t.Fatal("not exactly one attempt", realCalls)
			}
			if scenario == "network_unknown" {
				if e == nil {
					t.Fatal("unknown outcome accepted")
				}
			} else if e != nil {
				t.Fatal(e)
			}
			if _, e = transport.RoundTrip(request(body)); e == nil || realCalls != 1 {
				t.Fatal("second correction sent")
			}
			raw, e := os.ReadFile(filepath.Join(transport.directory, "new-response.json"))
			if e != nil || !json.Valid(raw) || bytes.Contains(raw, []byte(key)) {
				t.Fatal("response not safely preserved", e)
			}
		})
	}
}
