// Copyright 2026 BYNS. Licensed under the Apache License, Version 2.0.
package compose

import (
	"context"
	"errors"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
	"io"
	"sync/atomic"
	"testing"
	"time"
)

type lifecycleFixture struct {
	name string
	open func(context.Context) (*schema.StreamReader[string], error)
}

func (f *lifecycleFixture) Info(context.Context) (*schema.ToolInfo, error) {
	return &schema.ToolInfo{Name: f.name, ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{})}, nil
}
func (f *lifecycleFixture) StreamableRun(ctx context.Context, _ string, _ ...tool.Option) (*schema.StreamReader[string], error) {
	return f.open(ctx)
}
func lifecycleNode(t *testing.T, s *ToolScheduler, timeout time.Duration, tools ...tool.BaseTool) *ToolsNode {
	t.Helper()
	policies := map[string]ToolExecutionPolicy{}
	for _, f := range tools {
		info, _ := f.Info(context.Background())
		policies[info.Name] = ToolExecutionPolicy{Resource: "sdk", Timeout: timeout}
	}
	n, e := NewToolNode(context.Background(), &ToolsNodeConfig{Tools: tools, Scheduler: s, ToolPolicies: policies, MaxToolCallsPerBatch: 4})
	if e != nil {
		t.Fatal(e)
	}
	return n
}
func readStream(t *testing.T, r *schema.StreamReader[[]*schema.Message]) (string, error) {
	t.Helper()
	defer r.Close()
	var value string
	for {
		row, e := r.Recv()
		if e != nil {
			return value, e
		}
		for _, m := range row {
			if m != nil {
				value += m.Content
			}
		}
	}
}
func TestBYNSStreamSameResourceBatchDoesNotDeadlock(t *testing.T) {
	s := newTestScheduler(t, 4)
	fixture := func(name, value string) *lifecycleFixture {
		return &lifecycleFixture{name, func(context.Context) (*schema.StreamReader[string], error) {
			return schema.StreamReaderFromArray([]string{value}), nil
		}}
	}
	n := lifecycleNode(t, s, time.Second, fixture("a", "A"), fixture("b", "B"))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r, e := n.Stream(ctx, schedulerMessage("a", "b"))
	if e != nil {
		t.Fatal(e)
	}
	v, e := readStream(t, r)
	if e != io.EOF || !(v == "AB" || v == "BA") {
		t.Fatal(v, e)
	}
	<-r.ProducerDone()
	if st := s.Stats()["sdk"]; st.Active != 0 || st.Acquired != 2 || st.Released != 2 || st.PeakActive != 1 {
		t.Fatal(st)
	}
}
func TestBYNSStreamEarlyCloseKeepsLeaseUntilProducerStops(t *testing.T) {
	s := newTestScheduler(t, 4)
	started, release, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
	f := &lifecycleFixture{"slow", func(ctx context.Context) (*schema.StreamReader[string], error) {
		r, w := schema.Pipe[string](0)
		go func() {
			defer close(ended)
			defer w.Close()
			close(started)
			w.Send("first", nil)
			<-ctx.Done()
			<-release
		}()
		return r, nil
	}}
	n := lifecycleNode(t, s, time.Second, f)
	r, e := n.Stream(context.Background(), schedulerMessage("slow"))
	if e != nil {
		t.Fatal(e)
	}
	<-started
	if _, e = r.Recv(); e != nil {
		t.Fatal(e)
	}
	r.Close()
	r.Close()
	if s.Stats()["sdk"].Active != 1 {
		t.Fatal("close prematurely freed live producer")
	}
	select {
	case <-r.ProducerDone():
		t.Fatal("completion falsely acknowledged")
	default:
	}
	close(release)
	<-ended
	select {
	case <-r.ProducerDone():
	case <-time.After(time.Second):
		t.Fatal("producer never cleaned up")
	}
	if s.Stats()["sdk"].Active != 0 {
		t.Fatal("lease leaked")
	}
}
func TestBYNSStreamErrorCancelsSiblingAndPreservesFailure(t *testing.T) {
	s, e := NewToolScheduler(map[string]ToolResourceLimit{"sdk": {MaxConcurrent: 2, MaxQueued: 4}})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	cause := errors.New("fixture stream error")
	ready := make(chan struct{})
	ended := make(chan struct{})
	slow := &lifecycleFixture{"slow", func(ctx context.Context) (*schema.StreamReader[string], error) {
		r, w := schema.Pipe[string](0)
		go func() { defer close(ended); defer w.Close(); close(ready); <-ctx.Done() }()
		return r, nil
	}}
	bad := &lifecycleFixture{"bad", func(context.Context) (*schema.StreamReader[string], error) {
		<-ready
		r, w := schema.Pipe[string](1)
		w.Send("", cause)
		w.Close()
		return r, nil
	}}
	n := lifecycleNode(t, s, time.Second, slow, bad)
	r, e := n.Stream(context.Background(), schedulerMessage("slow", "bad"))
	if e != nil {
		t.Fatal(e)
	}
	_, e = readStream(t, r)
	if !errors.Is(e, cause) {
		t.Fatal("error replaced by EOF/cancellation", e)
	}
	<-ended
	<-r.ProducerDone()
	if st := s.Stats()["sdk"]; st.Active != 0 || st.Acquired != st.Released {
		t.Fatal(st)
	}
}
func TestBYNSStreamDeadlineWhileConstructorIgnoresCancel(t *testing.T) {
	s := newTestScheduler(t, 2)
	entered, release := make(chan struct{}), make(chan struct{})
	f := &lifecycleFixture{"stuck", func(context.Context) (*schema.StreamReader[string], error) {
		close(entered)
		<-release
		return schema.StreamReaderFromArray([]string{"late"}), nil
	}}
	n := lifecycleNode(t, s, 20*time.Millisecond, f)
	r, e := n.Stream(context.Background(), schedulerMessage("stuck"))
	if e != nil {
		t.Fatal(e)
	}
	<-entered
	_, e = readStream(t, r)
	if !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
	if s.Stats()["sdk"].Active != 1 {
		t.Fatal("constructor still running but lease freed")
	}
	close(release)
	<-r.ProducerDone()
	if s.Stats()["sdk"].Active != 0 {
		t.Fatal("lease leaked")
	}
}
func TestBYNSStreamCancelledAdmissionNeverStartsTool(t *testing.T) {
	s := newTestScheduler(t, 2)
	held, _ := s.Acquire(context.Background(), "sdk")
	defer held.Release()
	var calls int32
	f := &lifecycleFixture{"queued", func(context.Context) (*schema.StreamReader[string], error) {
		atomic.AddInt32(&calls, 1)
		return schema.StreamReaderFromArray([]string{"bad"}), nil
	}}
	n := lifecycleNode(t, s, time.Second, f)
	ctx, cancel := context.WithCancel(context.Background())
	r, e := n.Stream(ctx, schedulerMessage("queued"))
	if e != nil {
		t.Fatal(e)
	}
	schedulerAwait(t, func() bool { return s.Stats()["sdk"].Queued == 1 })
	cancel()
	_, e = readStream(t, r)
	if !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	<-r.ProducerDone()
	if calls != 0 || s.Stats()["sdk"].Queued != 0 {
		t.Fatal("cancelled queued stream started")
	}
}
func TestBYNSStreamConstructorErrorAndPanicRelease(t *testing.T) {
	for _, mode := range []string{"error", "panic"} {
		t.Run(mode, func(t *testing.T) {
			s := newTestScheduler(t, 1)
			f := &lifecycleFixture{"broken", func(context.Context) (*schema.StreamReader[string], error) {
				if mode == "panic" {
					panic("constructor fixture")
				}
				return nil, errors.New("open failed")
			}}
			n := lifecycleNode(t, s, time.Second, f)
			r, e := n.Stream(context.Background(), schedulerMessage("broken"))
			if e != nil {
				t.Fatal(e)
			}
			if _, e = readStream(t, r); e == nil || e == io.EOF {
				t.Fatal("error swallowed")
			}
			<-r.ProducerDone()
			if s.Stats()["sdk"].Active != 0 {
				t.Fatal("lease leaked")
			}
		})
	}
}
