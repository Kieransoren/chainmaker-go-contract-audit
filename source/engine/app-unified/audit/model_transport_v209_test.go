package audit

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type roundTrip209 func(*http.Request) (*http.Response, error)

func (f roundTrip209) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type trackedBody209 struct {
	reader        io.Reader
	closes, reads *int32
	closeErr      error
}

func (b *trackedBody209) Read(p []byte) (int, error) {
	atomic.AddInt32(b.reads, 1)
	return b.reader.Read(p)
}
func (b *trackedBody209) Close() error { atomic.AddInt32(b.closes, 1); return b.closeErr }

type brokenReader209 struct{ done bool }

func (b *brokenReader209) Read(p []byte) (int, error) {
	if b.done {
		return 0, io.ErrUnexpectedEOF
	}
	b.done = true
	return copy(p, `{"choices":`), io.ErrUnexpectedEOF
}

func transportConfig209() ModelConfig {
	return ModelConfig{transport209: true, Kind: "live", AllowLive: true, Endpoint: "http://127.0.0.1/model", Model: "local-fault-control", ProviderLabel: "LOCAL_TRANSPORT_TEST_NOT_LLM", Key: "test-credential-must-not-leak", Timeout: time.Second, InputByteLimit: 48000, MaxOutputTokens: 1800, PriceSource: "local fault test prices, no provider request", InputPriceUSD: .3, OutputPriceUSD: 1.2}
}
func invokeTransport209(t *testing.T, path string, ctx context.Context, c ModelConfig) (Usage, error) {
	t.Helper()
	if path == "quality" {
		var out ModelOutput
		return callQualityJSON(ctx, c, "Return JSON", map[string]string{"source": "package p"}, &out)
	}
	r := Analyze(ctx, Snapshot{Manifest: Manifest{Files: []File{{Path: "main.go", Data: []byte("package p\n")}}}}, nil, c)
	return r.Usage, r.Err
}

const successEnvelope209 = `{"choices":[{"message":{"content":"{\"findings\":[]}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":2,"completion_tokens":3}}`

func TestV209ClassifiesFaultsClosesBodiesAndKeepsUsageUnknown(t *testing.T) {
	for _, path := range []string{"quality", "analyze"} {
		for _, tc := range []struct {
			name, want string
			status     int
			reader     func() io.Reader
			closeErr   error
		}{
			{"partial_read", "MODEL_RESPONSE_READ_FAILED", 200, func() io.Reader { return &brokenReader209{} }, nil},
			{"oversized", "MODEL_RESPONSE_TOO_LARGE", 200, func() io.Reader { return strings.NewReader(strings.Repeat("x", 1024*1024+1)) }, nil},
			{"http503", "MODEL_HTTP_503", 503, func() io.Reader { return strings.NewReader("must not read provider error text") }, nil},
			{"close_failed", "MODEL_RESPONSE_CLOSE_FAILED", 200, func() io.Reader { return strings.NewReader(successEnvelope209) }, errors.New("test-credential-must-not-leak")},
			{"read_and_close_failed", "MODEL_RESPONSE_READ_FAILED", 200, func() io.Reader { return &brokenReader209{} }, errors.New("test-credential-must-not-leak")},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				var calls, closes, reads int32
				old := http.DefaultTransport
				defer func() { http.DefaultTransport = old }()
				http.DefaultTransport = roundTrip209(func(r *http.Request) (*http.Response, error) {
					atomic.AddInt32(&calls, 1)
					return &http.Response{StatusCode: tc.status, Header: make(http.Header), Body: &trackedBody209{reader: tc.reader(), closes: &closes, reads: &reads, closeErr: tc.closeErr}, Request: r}, nil
				})
				u, err := invokeTransport209(t, path, context.Background(), transportConfig209())
				if err == nil || err.Error() != tc.want {
					t.Fatalf("wrong failure class: %v want %s", err, tc.want)
				}
				known := tc.name == "close_failed"
				if calls != 1 || closes != 1 || u.Requests != 1 || !known && (u.InputTokens != -1 || u.OutputTokens != -1 || u.CostKnownUSD) || known && (u.InputTokens != 2 || u.OutputTokens != 3 || !u.CostKnownUSD) {
					t.Fatalf("retry, close or billing error: calls%d closes%d usage%s", calls, closes, JSON(u))
				}
				if u.Transport209 == nil || !u.Transport209.BodyClosed || u.Transport209.AutomaticRetry || u.Transport209.ErrorClass != tc.want || u.Transport209.CloseFailed != (tc.closeErr != nil) {
					t.Fatalf("missing bounded lifecycle diagnostics: %s", JSON(u))
				}
				if strings.Contains(string(JSON(u)), "test-credential") || strings.Contains(err.Error(), "test-credential") {
					t.Fatal("private error detail exposed")
				}
				if tc.status == 503 && reads != 0 {
					t.Fatal("unbounded error response drained")
				}
			})
		}
	}
}

func TestV209PreSendCancellationDoesNotAttemptOrInventBilling(t *testing.T) {
	for _, path := range []string{"quality", "analyze"} {
		t.Run(path, func(t *testing.T) {
			old := http.DefaultTransport
			defer func() { http.DefaultTransport = old }()
			var calls int32
			http.DefaultTransport = roundTrip209(func(r *http.Request) (*http.Response, error) {
				atomic.AddInt32(&calls, 1)
				return nil, errors.New("must not send")
			})
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			u, err := invokeTransport209(t, path, ctx, transportConfig209())
			if err == nil || err.Error() != "MODEL_REQUEST_CANCELLED" || calls != 0 || u.Requests != 0 || u.InputTokens != 0 || u.OutputTokens != 0 || !u.CostKnownUSD || u.Transport209 == nil || u.Transport209.Attempted {
				t.Fatalf("cancelled request accounting: %v %s", err, JSON(u))
			}
		})
	}
}

func TestV209CloseFailureDoesNotTrustMissingAmbiguousOrInvalidUsage(t *testing.T) {
	for _, path := range []string{"quality", "analyze"} {
		for _, raw := range []string{
			`{"choices":[{"message":{"content":"{}"}}]}`,
			`{"choices":[{"message":{"content":"{}"}}],"usage":{"prompt_tokens":-1,"completion_tokens":3}}`,
			`{"choices":[{"message":{"content":"{}"}}],"usage":{"prompt_tokens":2,"prompt_tokens":8,"completion_tokens":3}}`,
		} {
			t.Run(path+"/"+Hash([]byte(raw))[:8], func(t *testing.T) {
				old := http.DefaultTransport
				defer func() { http.DefaultTransport = old }()
				var closes, reads int32
				http.DefaultTransport = roundTrip209(func(r *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: &trackedBody209{reader: strings.NewReader(raw), closes: &closes, reads: &reads, closeErr: io.ErrClosedPipe}, Request: r}, nil
				})
				u, e := invokeTransport209(t, path, context.Background(), transportConfig209())
				if e == nil || e.Error() != "MODEL_RESPONSE_CLOSE_FAILED" || u.InputTokens != -1 || u.OutputTokens != -1 || u.CostKnownUSD || closes != 1 {
					t.Fatalf("ambiguous usage accepted: %v %s", e, JSON(u))
				}
			})
		}
	}
}
