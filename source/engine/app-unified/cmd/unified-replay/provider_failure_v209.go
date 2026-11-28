package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"byns/audit/audit"
)

type recordedBodyFailure209 struct {
	reader            io.Reader
	readErr, closeErr error
}

func (b *recordedBodyFailure209) Read(p []byte) (int, error) {
	if b.readErr != nil {
		return 0, b.readErr
	}
	return b.reader.Read(p)
}
func (b *recordedBodyFailure209) Close() error { return b.closeErr }

type zeroBody209 struct{}

func (zeroBody209) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

// Called only after request SHA and tape binding. These synthetic faults replay
// saved public error classes, never original HTTP bytes, root cause or billing.
func recordedProviderFailure209(c audit.QualityCall, q *http.Request, allowed bool) (*http.Response, error, bool) {
	if !allowed || c.Usage.Requests != 1 || c.RawOutput != "" {
		return nil, nil, false
	}
	unknown := c.Usage.InputTokens == -1 && c.Usage.OutputTokens == -1 && !c.Usage.CostKnown && !c.Usage.CostKnownUSD
	if !unknown && !(c.Error == "MODEL_RESPONSE_CLOSE_FAILED" && c.Usage.InputTokens >= 0 && c.Usage.OutputTokens >= 0) {
		return nil, nil, false
	}
	reply := func(status int, body io.ReadCloser) (*http.Response, error, bool) {
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: body, Request: q}, nil, true
	}
	if strings.HasPrefix(c.Error, "MODEL_HTTP_") {
		code, e := strconv.Atoi(strings.TrimPrefix(c.Error, "MODEL_HTTP_"))
		if e != nil || code < 400 || code > 599 || c.Error != fmt.Sprintf("MODEL_HTTP_%d", code) {
			return nil, nil, false
		}
		return reply(code, io.NopCloser(bytes.NewReader(nil)))
	}
	switch c.Error {
	case "MODEL_RESPONSE_LIMIT", "MODEL_RESPONSE_READ_FAILED":
		return reply(200, &recordedBodyFailure209{readErr: io.ErrUnexpectedEOF})
	case "MODEL_RESPONSE_TIMEOUT":
		return reply(200, &recordedBodyFailure209{readErr: context.DeadlineExceeded})
	case "MODEL_RESPONSE_CANCELLED":
		return reply(200, &recordedBodyFailure209{readErr: context.Canceled})
	case "MODEL_RESPONSE_TOO_LARGE":
		return reply(200, &recordedBodyFailure209{reader: io.LimitReader(zeroBody209{}, 1024*1024+1)})
	case "MODEL_RESPONSE_CLOSE_FAILED":
		// Known reported tokens survive Close failure; missing usage remains absent.
		envelope := map[string]interface{}{"choices": []map[string]interface{}{{"message": map[string]string{"content": "{}"}, "finish_reason": "stop"}}}
		if !unknown {
			envelope["usage"] = map[string]int{"prompt_tokens": c.Usage.InputTokens, "completion_tokens": c.Usage.OutputTokens}
		}
		return reply(200, &recordedBodyFailure209{reader: bytes.NewReader(audit.JSON(envelope)), closeErr: io.ErrClosedPipe})
	case "MODEL_REQUEST_TIMEOUT":
		return nil, context.DeadlineExceeded, true
	case "MODEL_REQUEST_CANCELLED":
		return nil, context.Canceled, true
	case "MODEL_UNAVAILABLE_OR_TIMEOUT", "MODEL_REQUEST_TRANSPORT_FAILED":
		return nil, fmt.Errorf("RECORDED_SYNTHETIC_TRANSPORT_FAILURE"), true
	}
	return nil, nil, false
}
