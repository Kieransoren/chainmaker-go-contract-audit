package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"

	"byns/audit/audit"
)

func TestV209RecordedProviderFailuresRequireOptInAndExactRequest(t *testing.T) {
	body := []byte(`{"messages":[]}`)
	for _, code := range []string{"MODEL_HTTP_503", "MODEL_RESPONSE_LIMIT", "MODEL_RESPONSE_READ_FAILED", "MODEL_RESPONSE_TIMEOUT", "MODEL_RESPONSE_CANCELLED", "MODEL_RESPONSE_TOO_LARGE", "MODEL_RESPONSE_CLOSE_FAILED", "MODEL_REQUEST_TIMEOUT", "MODEL_REQUEST_CANCELLED", "MODEL_REQUEST_TRANSPORT_FAILED", "MODEL_UNAVAILABLE_OR_TIMEOUT"} {
		t.Run(code, func(t *testing.T) {
			c := audit.QualityCall{Error: code, RequestSHA: audit.Hash(body), Usage: audit.Usage{Requests: 1, InputTokens: -1, OutputTokens: -1}}
			run := func(raw []byte, allow bool) (*replayTransport, *http.Response, error) {
				rt := &replayTransport{tapes: map[string]*tape{"x": {calls: []audit.QualityCall{c}}}, allowProviderFailure: allow}
				q, _ := http.NewRequestWithContext(context.WithValue(context.Background(), tapeID{}, "x"), "POST", "https://api.deepseek.com/chat/completions", bytes.NewReader(raw))
				resp, e := rt.RoundTrip(q)
				return rt, resp, e
			}
			rt, resp, e := run(body, false)
			if e == nil || rt.tapes["x"].next != 0 {
				t.Fatal("fault replay not explicitly opted in")
			}
			if resp != nil {
				resp.Body.Close()
			}
			rt, resp, e = run([]byte(`{"changed":true}`), true)
			if e == nil || rt.mismatches != 1 || rt.tapes["x"].next != 0 {
				t.Fatal("changed request consumed tape")
			}
			if resp != nil {
				resp.Body.Close()
			}
			rt, resp, e = run(body, true)
			if rt.tapes["x"].next != 1 || rt.bodies != 1 || rt.mismatches != 0 || resp == nil && e == nil {
				t.Fatal("bound fault not consumed exactly once")
			}
			if resp != nil {
				io.Copy(io.Discard, io.LimitReader(resp.Body, 1024*1024+2))
				resp.Body.Close()
			}
		})
	}
}

func TestV209FailureReplayRejectsInventedOrSuccessfulRecords(t *testing.T) {
	q, _ := http.NewRequest("POST", "https://api.deepseek.com/chat/completions", nil)
	base := audit.QualityCall{Error: "MODEL_HTTP_503", Usage: audit.Usage{Requests: 1, InputTokens: -1, OutputTokens: -1}}
	for _, mutate := range []func(*audit.QualityCall){
		func(c *audit.QualityCall) { c.RawOutput = `{}` }, func(c *audit.QualityCall) { c.Usage.Requests = 0 }, func(c *audit.QualityCall) { c.Usage.InputTokens = 3 }, func(c *audit.QualityCall) { c.Error = "MODEL_HTTP_200" }, func(c *audit.QualityCall) { c.Error = "MODEL_HTTP_0503" }, func(c *audit.QualityCall) { c.Error = "MODEL_HTTP_503 extra" }, func(c *audit.QualityCall) { c.Error = "INVENTED_PROVIDER_ERROR" },
	} {
		c := base
		mutate(&c)
		_, _, ok := recordedProviderFailure209(c, q, true)
		if ok {
			t.Fatal("invalid fault accepted", c)
		}
	}
	c := base
	c.Error = "MODEL_RESPONSE_CLOSE_FAILED"
	c.Usage.InputTokens = 2
	c.Usage.OutputTokens = 3
	c.Usage.CostKnownUSD = true
	resp, e, ok := recordedProviderFailure209(c, q, true)
	if !ok || e != nil {
		t.Fatal("reported Close-failure usage discarded")
	}
	defer resp.Body.Close()
	raw, e := io.ReadAll(resp.Body)
	if e != nil || !bytes.Contains(raw, []byte(`"prompt_tokens": 2`)) {
		t.Fatal("known usage not reproduced", string(raw), e)
	}
}
