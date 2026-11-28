package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// Timings cover HTTP phases only. They are not model-token serving metrics.
type ModelTransport209 struct {
	Version        string `json:"version"`
	Phase          string `json:"phase"`
	ErrorClass     string `json:"error_class,omitempty"`
	Attempted      bool   `json:"request_attempted"`
	HTTPStatus     int    `json:"http_status,omitempty"`
	ResponseBytes  int    `json:"response_bytes_read"`
	HeadersMS      int64  `json:"headers_ms"`
	BodyReadMS     int64  `json:"body_read_ms"`
	CleanupMS      int64  `json:"cleanup_ms"`
	HTTPMS         int64  `json:"http_ms"`
	BodyClosed     bool   `json:"body_close_completed"`
	BodyCloseOwner string `json:"body_close_owner,omitempty"`
	CloseFailed    bool   `json:"body_close_failed"`
	AutomaticRetry bool   `json:"automatic_retry"`
}

const modelResponseLimit209 = 1024 * 1024

func transportFailure209(ctx context.Context, err error, phase string) error {
	prefix := "MODEL_REQUEST_"
	if phase == "response_body" {
		prefix = "MODEL_RESPONSE_"
	}
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return fmt.Errorf("%sCANCELLED", prefix)
	}
	var network net.Error
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) && network.Timeout() {
		return fmt.Errorf("%sTIMEOUT", prefix)
	}
	if phase == "response_body" {
		return fmt.Errorf("MODEL_RESPONSE_READ_FAILED")
	}
	return fmt.Errorf("MODEL_REQUEST_TRANSPORT_FAILED")
}

// One HTTP attempt. A returned response is closed before this function returns,
// so the caller's model resource lease also covers response cleanup.
func requestModelHTTP209(parent context.Context, c ModelConfig, body []byte, timeout time.Duration) (raw []byte, trace *ModelTransport209, err error) {
	trace = &ModelTransport209{Version: "model-http-lifecycle/1.0", Phase: "before_send"}
	begin := time.Now()
	defer func() {
		trace.HTTPMS = time.Since(begin).Milliseconds()
		if err != nil {
			trace.ErrorClass = err.Error()
		}
	}()
	if e := parent.Err(); e != nil {
		return nil, trace, transportFailure209(parent, e, "request")
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint, bytes.NewReader(body))
	if e != nil {
		return nil, trace, fmt.Errorf("MODEL_REQUEST_INVALID")
	}
	req.Header.Set("Authorization", "Bearer "+c.Key)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("REDIRECT_REFUSED") }}
	trace.Phase = "request"
	trace.Attempted = true
	resp, e := client.Do(req)
	trace.HeadersMS = time.Since(begin).Milliseconds()
	if e != nil {
		// net/http returns a non-nil response on a rejected redirect with its
		// response body already closed. A second Close would violate ownership.
		if resp != nil {
			trace.HTTPStatus = resp.StatusCode
			trace.BodyClosed = true
			trace.BodyCloseOwner = "NET_HTTP_CLIENT"
			trace.Phase = "redirect"
		}
		return nil, trace, transportFailure209(ctx, e, "request")
	}
	trace.HTTPStatus = resp.StatusCode
	trace.BodyCloseOwner = "MODEL_HTTP_HELPER"
	defer func() {
		cleanup := time.Now()
		closeErr := resp.Body.Close()
		trace.CleanupMS = time.Since(cleanup).Milliseconds()
		trace.BodyClosed = true
		trace.CloseFailed = closeErr != nil
		if closeErr != nil && err == nil {
			trace.Phase = "response_close"
			err = fmt.Errorf("MODEL_RESPONSE_CLOSE_FAILED")
		}
	}()
	if resp.StatusCode != http.StatusOK {
		trace.Phase = "response_headers"
		return nil, trace, fmt.Errorf("MODEL_HTTP_%d", resp.StatusCode)
	}
	trace.Phase = "response_body"
	readStart := time.Now()
	raw, e = io.ReadAll(io.LimitReader(resp.Body, modelResponseLimit209+1))
	trace.BodyReadMS = time.Since(readStart).Milliseconds()
	trace.ResponseBytes = len(raw)
	if len(raw) > modelResponseLimit209 {
		return nil, trace, fmt.Errorf("MODEL_RESPONSE_TOO_LARGE")
	}
	if e != nil {
		return nil, trace, transportFailure209(ctx, e, "response_body")
	}
	trace.Phase = "complete"
	return raw, trace, nil
}

func applyTransportUsage209(u *Usage, trace *ModelTransport209) {
	u.Transport209 = trace
	if trace.Attempted {
		u.Requests = 1
		u.InputTokens = -1
		u.OutputTokens = -1
		return
	}
	// No HTTP attempt occurred; zero provider tokens/cost is known independently
	// of a price quote. A sent attempt with missing usage never takes this branch.
	u.Requests = 0
	u.InputTokens = 0
	u.OutputTokens = 0
	u.CostKnown = true
	u.CostKnownUSD = true
}

// A failed Close does not erase authoritative usage in a completely received,
// valid envelope. No model text is accepted through this accounting-only path.
func recoverClosedResponseUsage209(u *Usage, c ModelConfig, raw []byte, quality bool) {
	if rejectDuplicateKeys(raw) != nil {
		return
	}
	var envelope struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
			Finish string `json:"finish_reason"`
		} `json:"choices"`
		Usage *struct {
			Input  int `json:"prompt_tokens"`
			Output int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(raw, &envelope) != nil || len(envelope.Choices) != 1 || envelope.Usage == nil || envelope.Usage.Input < 0 || envelope.Usage.Output < 0 {
		return
	}
	u.InputTokens = envelope.Usage.Input
	u.OutputTokens = envelope.Usage.Output
	u.PriceSource = c.PriceSource
	if quality || c.InputPriceUSD > 0 || c.OutputPriceUSD > 0 {
		u.CostEstimateUSD = (float64(u.InputTokens)*c.InputPriceUSD + float64(u.OutputTokens)*c.OutputPriceUSD) / 1e6
		u.CostKnownUSD = c.PriceSource != ""
	} else {
		u.CostEstimate = (float64(u.InputTokens)*c.InputPrice + float64(u.OutputTokens)*c.OutputPrice) / 1e6
		u.CostKnown = c.PriceSource != ""
	}
}
