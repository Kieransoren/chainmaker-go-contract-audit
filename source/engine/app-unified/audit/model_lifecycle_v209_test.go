package audit

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type contextReader209 struct {
	ctx     context.Context
	entered chan struct{}
	once    sync.Once
}

func (b *contextReader209) Read([]byte) (int, error) {
	b.once.Do(func() {
		if b.entered != nil {
			close(b.entered)
		}
	})
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

type delayedReader209 struct {
	reader io.Reader
	once   sync.Once
}

func (b *delayedReader209) Read(p []byte) (int, error) {
	b.once.Do(func() { time.Sleep(20 * time.Millisecond) })
	return b.reader.Read(p)
}

type heldCloseBody209 struct {
	entered, release chan struct{}
	closed           *int32
}

func (b *heldCloseBody209) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (b *heldCloseBody209) Close() error {
	close(b.entered)
	<-b.release
	atomic.AddInt32(b.closed, 1)
	return nil
}

func TestV209TimeoutPhasesRemainDistinctAndCloseOnlyObtainedBodies(t *testing.T) {
	for _, path := range []string{"quality", "analyze"} {
		for _, phase := range []string{"request", "response_body"} {
			t.Run(path+"/"+phase, func(t *testing.T) {
				old := http.DefaultTransport
				defer func() { http.DefaultTransport = old }()
				var calls, closes, reads int32
				http.DefaultTransport = roundTrip209(func(r *http.Request) (*http.Response, error) {
					atomic.AddInt32(&calls, 1)
					if phase == "request" {
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: &trackedBody209{reader: &contextReader209{ctx: r.Context()}, closes: &closes, reads: &reads}, Request: r}, nil
				})
				c := transportConfig209()
				c.Timeout = 25 * time.Millisecond
				u, err := invokeTransport209(t, path, context.Background(), c)
				want := "MODEL_REQUEST_TIMEOUT"
				expectedClosed := int32(0)
				if phase == "response_body" {
					want = "MODEL_RESPONSE_TIMEOUT"
					expectedClosed = 1
				}
				if err == nil || err.Error() != want || calls != 1 || closes != expectedClosed || u.Requests != 1 || u.InputTokens != -1 || u.OutputTokens != -1 || u.CostKnownUSD || u.Transport209 == nil || u.Transport209.Phase != phase {
					t.Fatalf("timeout accounting: %v %s calls%d closes%d", err, JSON(u), calls, closes)
				}
			})
		}
	}
}

func TestV209CancelAfterHeadersJoinsReadAndClosesBeforeReturn(t *testing.T) {
	for _, path := range []string{"quality", "analyze"} {
		t.Run(path, func(t *testing.T) {
			old := http.DefaultTransport
			defer func() { http.DefaultTransport = old }()
			var calls, closes, reads int32
			entered := make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			http.DefaultTransport = roundTrip209(func(r *http.Request) (*http.Response, error) {
				atomic.AddInt32(&calls, 1)
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: &trackedBody209{reader: &contextReader209{ctx: r.Context(), entered: entered}, closes: &closes, reads: &reads}, Request: r}, nil
			})
			type result struct {
				usage Usage
				err   error
			}
			done := make(chan result, 1)
			go func() { u, e := invokeTransport209(t, path, ctx, transportConfig209()); done <- result{u, e} }()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("read did not start")
			}
			cancel()
			select {
			case got := <-done:
				if got.err == nil || got.err.Error() != "MODEL_RESPONSE_CANCELLED" || calls != 1 || closes != 1 || got.usage.Transport209 == nil || !got.usage.Transport209.BodyClosed || got.usage.CostKnownUSD {
					t.Fatalf("cancel cleanup/accounting: %v %s", got.err, JSON(got.usage))
				}
			case <-time.After(3 * time.Second):
				t.Fatal("cancelled body reader did not join")
			}
		})
	}
}

func TestV209SuccessRequestBytesAndContentUnchangedLatencyIncludesBody(t *testing.T) {
	for _, path := range []string{"quality", "analyze"} {
		t.Run(path, func(t *testing.T) {
			old := http.DefaultTransport
			defer func() { http.DefaultTransport = old }()
			var bodies [][]byte
			var closes, reads int32
			http.DefaultTransport = roundTrip209(func(r *http.Request) (*http.Response, error) {
				raw, e := io.ReadAll(r.Body)
				r.Body.Close()
				if e != nil {
					return nil, e
				}
				bodies = append(bodies, raw)
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: &trackedBody209{reader: &delayedReader209{reader: strings.NewReader(successEnvelope209)}, closes: &closes, reads: &reads}, Request: r}, nil
			})
			c := transportConfig209()
			c.transport209 = false
			legacy, e := invokeTransport209(t, path, context.Background(), c)
			if e != nil {
				t.Fatal(e)
			}
			c.transport209 = true
			current, e := invokeTransport209(t, path, context.Background(), c)
			if e != nil {
				t.Fatal(e)
			}
			if len(bodies) != 2 || Hash(bodies[0]) != Hash(bodies[1]) || closes != 2 || legacy.Transport209 != nil || current.Transport209 == nil || !current.Transport209.BodyClosed || current.Transport209.BodyReadMS < 10 || current.LatencyMS < current.Transport209.BodyReadMS || current.Transport209.HTTPMS < current.Transport209.BodyReadMS {
				t.Fatalf("body/timing boundary not preserved: %s %s", JSON(legacy), JSON(current))
			}
			if current.InputTokens != legacy.InputTokens || current.OutputTokens != legacy.OutputTokens || !current.CostKnownUSD || current.CostEstimateUSD != legacy.CostEstimateUSD {
				t.Fatal("authoritative usage changed")
			}
			if path == "analyze" && current.LatencyMS <= legacy.LatencyMS {
				t.Fatal("Analyze still reports headers-only latency")
			}
		})
	}
}

func TestV209EinoLeaseAndReportWaitForResponseClose(t *testing.T) {
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	var calls, closed int32
	http.DefaultTransport = roundTrip209(func(r *http.Request) (*http.Response, error) {
		atomic.AddInt32(&calls, 1)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: &heldCloseBody209{entered: entered, release: release, closed: &closed}, Request: r}, nil
	})
	dir, _ := qualityFixture(t, "package p\nfunc f(){}\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan Report, 1)
	store := Store{Root: t.TempDir()}
	go func() {
		r, _ := Run(ctx, store, Request{Path: dir, Project: "body-close", Mode: "audit", Model: transportConfig209()})
		done <- r
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("response close not reached")
	}
	cancel()
	select {
	case <-done:
		t.Fatal("report saved while body close still in flight")
	case <-time.After(15 * time.Millisecond):
	}
	if UnifiedResourceStats()["model"].Active < 1 {
		t.Fatal("model lease released before response close")
	}
	unblock()
	select {
	case report := <-done:
		if calls != 1 || closed != 1 || UnifiedResourceStats()["model"].Active != 0 || len(report.Quality.Calls) != 1 || report.Quality.Calls[0].Error != "MODEL_RESPONSE_READ_FAILED" || report.Quality.Calls[0].Usage.Transport209 == nil || !report.Quality.Calls[0].Usage.Transport209.BodyClosed {
			t.Fatalf("unfinished cleanup or retries: %s", JSON(report.Quality))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("report did not join cleanup")
	}
}

func TestV209AggregateUsageDoesNotPresentOneCallsTraceAsAllCalls(t *testing.T) {
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	var closes, reads int32
	http.DefaultTransport = roundTrip209(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: &trackedBody209{reader: strings.NewReader(successEnvelope209), closes: &closes, reads: &reads}, Request: r}, nil
	})
	s := &unifiedSession{q: Request{Model: transportConfig209()}, store: Store{Root: t.TempDir()}, caller: callQualityJSON, r: Report{Quality: &QualityReport{}}}
	for _, stage := range []string{"first", "second"} {
		var out ModelOutput
		if e := s.model(context.Background(), stage, "JSON", map[string]string{"source": "package p"}, &out); e != nil {
			t.Fatal(e)
		}
	}
	if len(s.r.Quality.Calls) != 2 || s.r.Usage.Requests != 2 || s.r.Usage.Transport209 != nil || closes != 2 {
		t.Fatalf("aggregate mislabels per-call phases: %s", JSON(s.r.Usage))
	}
	for _, c := range s.r.Quality.Calls {
		if c.Usage.Transport209 == nil || !c.Usage.Transport209.BodyClosed {
			t.Fatal("per-call trace lost")
		}
	}
}
