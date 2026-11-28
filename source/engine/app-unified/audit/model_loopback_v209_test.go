package audit

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type observedBody209 struct {
	io.ReadCloser
	entered chan struct{}
	once    sync.Once
	closed  *int32
}

func (b *observedBody209) Read(p []byte) (int, error) {
	b.once.Do(func() {
		if b.entered != nil {
			close(b.entered)
		}
	})
	return b.ReadCloser.Read(p)
}
func (b *observedBody209) Close() error { atomic.AddInt32(b.closed, 1); return b.ReadCloser.Close() }

func TestV209RealLoopbackCancellationPropagatesAndCloses(t *testing.T) {
	for _, path := range []string{"quality", "analyze"} {
		t.Run(path, func(t *testing.T) {
			var requests, closed int32
			serverDone := make(chan struct{})
			entered := make(chan struct{})
			releaseServer := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&requests, 1)
				io.Copy(io.Discard, io.LimitReader(r.Body, 128*1024+1))
				r.Body.Close()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(200)
				w.Write([]byte(`{"choices":`))
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
				case <-releaseServer:
				}
				close(serverDone)
			}))
			defer server.Close()
			defer close(releaseServer)
			old := http.DefaultTransport
			base := old.(*http.Transport).Clone()
			base.DisableKeepAlives = true
			defer base.CloseIdleConnections()
			defer func() { http.DefaultTransport = old }()
			http.DefaultTransport = roundTrip209(func(r *http.Request) (*http.Response, error) {
				resp, e := base.RoundTrip(r)
				if e == nil {
					resp.Body = &observedBody209{ReadCloser: resp.Body, entered: entered, closed: &closed}
				}
				return resp, e
			})
			c := transportConfig209()
			c.Endpoint = server.URL
			c.Timeout = 3 * time.Second
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			type result struct {
				u Usage
				e error
			}
			done := make(chan result, 1)
			go func() { u, e := invokeTransport209(t, path, ctx, c); done <- result{u, e} }()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("real response body not entered")
			}
			cancel()
			select {
			case got := <-done:
				if got.e == nil || got.e.Error() != "MODEL_RESPONSE_CANCELLED" || got.u.Transport209 == nil || !got.u.Transport209.BodyClosed || got.u.CostKnownUSD || requests != 1 || closed != 1 {
					t.Fatalf("real cancellation failure %v %s", got.e, JSON(got.u))
				}
			case <-time.After(3 * time.Second):
				t.Fatal("real body did not cancel")
			}
			select {
			case <-serverDone:
			case <-time.After(3 * time.Second):
				t.Fatal("server request context leaked")
			}
		})
	}
}

func TestV209SuccessfulCallsReuseOneRealHTTPConnection(t *testing.T) {
	var connections, requests, closed int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, successEnvelope209)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			atomic.AddInt32(&connections, 1)
		}
	}
	server.Start()
	defer server.Close()
	old := http.DefaultTransport
	base := old.(*http.Transport).Clone()
	defer base.CloseIdleConnections()
	defer func() { http.DefaultTransport = old }()
	http.DefaultTransport = roundTrip209(func(r *http.Request) (*http.Response, error) {
		resp, e := base.RoundTrip(r)
		if e == nil {
			resp.Body = &observedBody209{ReadCloser: resp.Body, closed: &closed}
		}
		return resp, e
	})
	c := transportConfig209()
	c.Endpoint = server.URL
	for _, path := range []string{"quality", "analyze"} {
		u, e := invokeTransport209(t, path, context.Background(), c)
		if e != nil || u.Transport209 == nil || !u.Transport209.BodyClosed || !u.CostKnownUSD {
			t.Fatalf("real success %v %s", e, JSON(u))
		}
	}
	if requests != 2 || connections != 1 || closed != 2 {
		t.Fatalf("connection/close reuse lost: requests%d connections%d closes%d", requests, connections, closed)
	}
}

func TestV209RefusedRedirectBodyIsClosedOnceByHTTPClient(t *testing.T) {
	var calls, closes, reads int32
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	http.DefaultTransport = roundTrip209(func(r *http.Request) (*http.Response, error) {
		atomic.AddInt32(&calls, 1)
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"http://127.0.0.1/forbidden"}}, Body: &trackedBody209{reader: &brokenReader209{}, closes: &closes, reads: &reads}, Request: r}, nil
	})
	var out ModelOutput
	u, e := callQualityJSON(context.Background(), transportConfig209(), "JSON", map[string]string{"source": "package p"}, &out)
	if e == nil || e.Error() != "MODEL_REQUEST_TRANSPORT_FAILED" || calls != 1 || closes != 1 || u.Transport209 == nil || !u.Transport209.BodyClosed || u.Transport209.BodyCloseOwner != "NET_HTTP_CLIENT" || u.Transport209.HTTPStatus != 302 {
		t.Fatalf("redirect ownership/retry failure %v %s calls%d closes%d", e, JSON(u), calls, closes)
	}
}
