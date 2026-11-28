// Copyright 2026 BYNS. Licensed under the Apache License, Version 2.0.
package compose

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

func schedulerAwait(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("scheduler condition timeout")
		}
		time.Sleep(time.Millisecond)
	}
}
func newTestScheduler(t *testing.T, queue int) *ToolScheduler {
	t.Helper()
	s, e := NewToolScheduler(map[string]ToolResourceLimit{"sdk": {MaxConcurrent: 1, MaxQueued: queue}, "read": {MaxConcurrent: 2, MaxQueued: 4}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Close)
	return s
}
func TestBYNSSchedulerConfigAndCopies(t *testing.T) {
	for _, v := range []map[string]ToolResourceLimit{nil, {"": {MaxConcurrent: 1}}, {"sdk": {MaxConcurrent: 0}}, {"sdk": {MaxConcurrent: 1, MaxQueued: -1}}} {
		if _, e := NewToolScheduler(v); e == nil {
			t.Fatal("invalid limits accepted")
		}
	}
	limits := map[string]ToolResourceLimit{"sdk": {MaxConcurrent: 1, MaxQueued: 0}}
	s, e := NewToolScheduler(limits)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	limits["sdk"] = ToolResourceLimit{MaxConcurrent: 99, MaxQueued: 99}
	l, e := s.Acquire(context.Background(), "sdk")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Acquire(context.Background(), "sdk"); !errors.Is(e, ErrToolQueueFull) {
		t.Fatal(e)
	}
	st := s.Stats()
	st["sdk"] = ToolResourceStats{Active: 99}
	if s.Stats()["sdk"].Active != 1 {
		t.Fatal("mutable snapshot")
	}
	l.Release()
	l.Release()
	if s.Stats()["sdk"].Active != 0 || s.Stats()["sdk"].Released != 1 {
		t.Fatal("double release")
	}
	if _, e = s.Acquire(context.Background(), "other"); !errors.Is(e, ErrUnknownToolResource) {
		t.Fatal(e)
	}
}
func TestBYNSFIFOQueueCancellationAndResourceIndependence(t *testing.T) {
	s := newTestScheduler(t, 3)
	held, e := s.Acquire(context.Background(), "sdk")
	if e != nil {
		t.Fatal(e)
	}
	acquired := make(chan string, 3)
	aRelease := make(chan struct{})
	var wg sync.WaitGroup
	enqueue := func(id string, ctx context.Context, release <-chan struct{}) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l, e := s.Acquire(ctx, "sdk")
			if e != nil {
				acquired <- id + ":cancel"
				return
			}
			acquired <- id
			if release != nil {
				<-release
			}
			l.Release()
		}()
	}
	enqueue("a", context.Background(), aRelease)
	schedulerAwait(t, func() bool { return s.Stats()["sdk"].Queued == 1 })
	ctx, cancel := context.WithCancel(context.Background())
	enqueue("b", ctx, nil)
	schedulerAwait(t, func() bool { return s.Stats()["sdk"].Queued == 2 })
	enqueue("c", context.Background(), nil)
	schedulerAwait(t, func() bool { return s.Stats()["sdk"].Queued == 3 })
	read, e := s.Acquire(context.Background(), "read")
	if e != nil {
		t.Fatal("unrelated resource blocked")
	}
	read.Release()
	cancel()
	if next := <-acquired; next != "b:cancel" {
		t.Fatal(next)
	}
	held.Release()
	if next := <-acquired; next != "a" {
		t.Fatal("not FIFO", next)
	}
	close(aRelease)
	if next := <-acquired; next != "c" {
		t.Fatal(next)
	}
	wg.Wait()
	st := s.Stats()["sdk"]
	if st.Active != 0 || st.Queued != 0 || st.PeakActive != 1 || st.CancelledWhileQueued != 1 {
		t.Fatal(st)
	}
}
func TestBYNSQueueOverflowDeadlineAndClose(t *testing.T) {
	s := newTestScheduler(t, 1)
	held, _ := s.Acquire(context.Background(), "sdk")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := s.Acquire(ctx, "sdk"); done <- e }()
	schedulerAwait(t, func() bool { return s.Stats()["sdk"].Queued == 1 })
	if _, e := s.Acquire(context.Background(), "sdk"); !errors.Is(e, ErrToolQueueFull) {
		t.Fatal(e)
	}
	if e := <-done; !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
	go func() { _, e := s.Acquire(context.Background(), "sdk"); done <- e }()
	schedulerAwait(t, func() bool { return s.Stats()["sdk"].Queued == 1 })
	s.Close()
	s.Close()
	if e := <-done; !errors.Is(e, ErrToolSchedulerClosed) {
		t.Fatal(e)
	}
	if st := s.Stats()["sdk"]; st.Active != 1 || st.Queued != 0 {
		t.Fatal("close freed live execution", st)
	}
	if _, e := s.Acquire(context.Background(), "sdk"); !errors.Is(e, ErrToolSchedulerClosed) {
		t.Fatal(e)
	}
	held.Release()
	if s.Stats()["sdk"].Active != 0 {
		t.Fatal("lease leaked")
	}
}
func TestBYNSHandoffCancellationRaceDoesNotLeak(t *testing.T) {
	s := newTestScheduler(t, 1)
	for i := 0; i < 100; i++ {
		held, _ := s.Acquire(context.Background(), "sdk")
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			l, e := s.Acquire(ctx, "sdk")
			if l != nil {
				l.Release()
			}
			done <- e
		}()
		schedulerAwait(t, func() bool { return s.Stats()["sdk"].Queued == 1 })
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); held.Release() }()
		go func() { defer wg.Done(); cancel() }()
		wg.Wait()
		<-done
		if st := s.Stats()["sdk"]; st.Active != 0 || st.Queued != 0 || st.Acquired != st.Released {
			t.Fatal(st)
		}
	}
}

type schedulerFixtureTool struct {
	name string
	run  func(context.Context) (string, error)
}

func (t *schedulerFixtureTool) Info(context.Context) (*schema.ToolInfo, error) {
	return &schema.ToolInfo{Name: t.name, ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{})}, nil
}
func (t *schedulerFixtureTool) InvokableRun(ctx context.Context, _ string, _ ...tool.Option) (string, error) {
	return t.run(ctx)
}
func schedulerMessage(names ...string) *schema.Message {
	calls := make([]schema.ToolCall, len(names))
	for i, name := range names {
		calls[i] = schema.ToolCall{ID: name, Function: schema.FunctionCall{Name: name, Arguments: "{}"}}
	}
	return schema.AssistantMessage("", calls)
}
func TestBYNSNodePreflightAndOverrides(t *testing.T) {
	s := newTestScheduler(t, 4)
	var calls int32
	f := func(context.Context) (string, error) { atomic.AddInt32(&calls, 1); return "ok", nil }
	a, b := &schedulerFixtureTool{"a", f}, &schedulerFixtureTool{"b", f}
	policies := map[string]ToolExecutionPolicy{"a": {Resource: "sdk"}}
	node, e := NewToolNode(context.Background(), &ToolsNodeConfig{Tools: []tool.BaseTool{a}, Scheduler: s, ToolPolicies: policies, MaxToolCallsPerBatch: 2})
	if e != nil {
		t.Fatal(e)
	}
	policies["a"] = ToolExecutionPolicy{Resource: "bad"}
	if _, e = node.Invoke(context.Background(), schedulerMessage("a", "b"), WithToolList(a, b)); e == nil || atomic.LoadInt32(&calls) != 0 {
		t.Fatal("dynamic policy bypass", e)
	}
	if _, e = node.Invoke(context.Background(), schedulerMessage("a", "a", "a")); e == nil || atomic.LoadInt32(&calls) != 0 {
		t.Fatal("batch limit bypass", e)
	}
	if _, e = node.Stream(context.Background(), schedulerMessage("a", "b"), WithToolList(a, b)); e == nil || atomic.LoadInt32(&calls) != 0 {
		t.Fatal("stream policy bypass", e)
	}
	if _, e = node.Invoke(context.Background(), schedulerMessage("a")); e != nil || atomic.LoadInt32(&calls) != 1 {
		t.Fatal("policy mutation escaped copy", e)
	}
	for _, conf := range []*ToolsNodeConfig{
		{Tools: []tool.BaseTool{a}, Scheduler: s, ToolPolicies: map[string]ToolExecutionPolicy{}},
		{Tools: []tool.BaseTool{a}, ToolPolicies: map[string]ToolExecutionPolicy{"a": {Resource: "sdk"}}},
		{Tools: []tool.BaseTool{a}, Scheduler: s, MaxToolCallsPerBatch: 1, ToolPolicies: map[string]ToolExecutionPolicy{"a": {Resource: "missing"}}},
	} {
		if _, e := NewToolNode(context.Background(), conf); e == nil {
			t.Fatal("invalid node config accepted")
		}
	}
}
func TestBYNSSharedNodesBoundConcurrencyAndKeepOrder(t *testing.T) {
	s := newTestScheduler(t, 8)
	var active, peak int32
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	body := func(context.Context) (string, error) {
		n := atomic.AddInt32(&active, 1)
		for {
			old := atomic.LoadInt32(&peak)
			if n <= old || atomic.CompareAndSwapInt32(&peak, old, n) {
				break
			}
		}
		entered <- struct{}{}
		<-release
		atomic.AddInt32(&active, -1)
		return "ok", nil
	}
	makeNode := func(name string) *ToolsNode {
		node, e := NewToolNode(context.Background(), &ToolsNodeConfig{Tools: []tool.BaseTool{&schedulerFixtureTool{name, body}}, Scheduler: s, ToolPolicies: map[string]ToolExecutionPolicy{name: {Resource: "sdk"}}, MaxToolCallsPerBatch: 2})
		if e != nil {
			t.Fatal(e)
		}
		return node
	}
	a, b := makeNode("a"), makeNode("b")
	done := make(chan error, 2)
	go func() { _, e := a.Invoke(context.Background(), schedulerMessage("a")); done <- e }()
	<-entered
	go func() { _, e := b.Invoke(context.Background(), schedulerMessage("b")); done <- e }()
	schedulerAwait(t, func() bool { return s.Stats()["sdk"].Queued == 1 })
	close(release)
	<-entered
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if peak != 1 {
		t.Fatal("capacity was node-local", peak)
	}
	fast := &schedulerFixtureTool{"fast", func(context.Context) (string, error) { return "second", nil }}
	slow := &schedulerFixtureTool{"slow", func(context.Context) (string, error) { time.Sleep(2 * time.Millisecond); return "first", nil }}
	node, e := NewToolNode(context.Background(), &ToolsNodeConfig{Tools: []tool.BaseTool{slow, fast}, Scheduler: s, ToolPolicies: map[string]ToolExecutionPolicy{"slow": {Resource: "read"}, "fast": {Resource: "read"}}, MaxToolCallsPerBatch: 2})
	if e != nil {
		t.Fatal(e)
	}
	rows, e := node.Invoke(context.Background(), schedulerMessage("slow", "fast"))
	if e != nil || rows[0].Content != "first" || rows[1].Content != "second" || rows[0].ToolCallID != "slow" {
		t.Fatal("result ordering changed", e)
	}
}
func TestBYNSPanicAndNonCooperativeTimeoutKeepResource(t *testing.T) {
	s := newTestScheduler(t, 2)
	panics := &schedulerFixtureTool{"panic", func(context.Context) (string, error) { panic("fixture") }}
	node, e := NewToolNode(context.Background(), &ToolsNodeConfig{Tools: []tool.BaseTool{panics}, Scheduler: s, ToolPolicies: map[string]ToolExecutionPolicy{"panic": {Resource: "sdk"}}, MaxToolCallsPerBatch: 1})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = node.Invoke(context.Background(), schedulerMessage("panic")); e == nil || s.Stats()["sdk"].Active != 0 {
		t.Fatal("panic leaked permit")
	}
	entered, deadlineReached, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	stubborn := &schedulerFixtureTool{"stubborn", func(ctx context.Context) (string, error) {
		close(entered)
		<-ctx.Done()
		close(deadlineReached)
		<-release
		return "late", nil
	}}
	node, e = NewToolNode(context.Background(), &ToolsNodeConfig{Tools: []tool.BaseTool{stubborn}, Scheduler: s, ToolPolicies: map[string]ToolExecutionPolicy{"stubborn": {Resource: "sdk", Timeout: 10 * time.Millisecond}}, MaxToolCallsPerBatch: 1})
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { _, e := node.Invoke(context.Background(), schedulerMessage("stubborn")); done <- e }()
	<-entered
	<-deadlineReached
	if s.Stats()["sdk"].Active != 1 {
		t.Fatal("timeout freed running resource")
	}
	close(release)
	if e := <-done; !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
	if s.Stats()["sdk"].Active != 0 {
		t.Fatal("permit leaked after return")
	}
}
