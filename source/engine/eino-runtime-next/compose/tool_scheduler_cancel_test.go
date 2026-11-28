// Copyright 2026 BYNS. Licensed under the Apache License, Version 2.0.
package compose

import (
	"context"
	"errors"
	"github.com/cloudwego/eino/components/tool"
	"sync/atomic"
	"testing"
)

func TestBYNSCancelledQueuedNodeNeverInvokesTool(t *testing.T) {
	s := newTestScheduler(t, 1)
	held, e := s.Acquire(context.Background(), "sdk")
	if e != nil {
		t.Fatal(e)
	}
	defer held.Release()
	var effects int32
	fixture := &schedulerFixtureTool{"queued", func(context.Context) (string, error) { atomic.AddInt32(&effects, 1); return "unexpected", nil }}
	node, e := NewToolNode(context.Background(), &ToolsNodeConfig{Tools: []tool.BaseTool{fixture}, Scheduler: s, ToolPolicies: map[string]ToolExecutionPolicy{"queued": {Resource: "sdk"}}, MaxToolCallsPerBatch: 1})
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := node.Invoke(ctx, schedulerMessage("queued")); done <- e }()
	schedulerAwait(t, func() bool { return s.Stats()["sdk"].Queued == 1 })
	cancel()
	if e := <-done; !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if atomic.LoadInt32(&effects) != 0 || s.Stats()["sdk"].Queued != 0 {
		t.Fatal("cancelled queued tool executed")
	}
	held.Release()
	if s.Stats()["sdk"].Active != 0 {
		t.Fatal("resource leaked")
	}
}
