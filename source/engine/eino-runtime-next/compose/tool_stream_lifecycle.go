// Copyright 2026 BYNS. Licensed under the Apache License, Version 2.0.
package compose

import (
	"context"
	"fmt"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/internal/safe"
	"github.com/cloudwego/eino/schema"
	"io"
	"runtime/debug"
	"sync"
)

// Scheduled streaming returns before admission/execution to avoid deadlocking
// a batch whose tools share a single slot. One bounded forwarding buffer serves
// the batch. Any runtime error cancels siblings; already emitted chunks are not
// a committed final result, and external side effects are not rolled back.
func (tn *ToolsNode) streamScheduled(parent context.Context, input *schema.Message, opts ...ToolsNodeOption) (*schema.StreamReader[[]*schema.Message], error) {
	opt := getToolsNodeOptions(opts...)
	tuple := tn.tuple
	if opt.ToolList != nil {
		var e error
		tuple, e = convTools(parent, opt.ToolList)
		if e != nil {
			return nil, e
		}
	}
	tasks, e := tn.genToolCallTasks(tuple, input)
	if e != nil {
		return nil, e
	}
	ctx, cancel := context.WithCancel(parent)
	completed := make(chan struct{})
	chunks := make(chan []*schema.Message)
	reader, writer := schema.PipeWithLifecycle[[]*schema.Message](1, cancel, completed)
	var firstError error
	var errorMu sync.Mutex
	var errorOnce sync.Once
	fail := func(err error) {
		if err == nil {
			return
		}
		errorOnce.Do(func() { errorMu.Lock(); firstError = err; errorMu.Unlock(); cancel() })
	}
	terminal := func() error {
		errorMu.Lock()
		e := firstError
		errorMu.Unlock()
		if e != nil {
			return e
		}
		return ctx.Err()
	}
	var wg sync.WaitGroup
	for i := range tasks {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			defer func() {
				if p := recover(); p != nil {
					fail(safe.NewPanicErr(p, debug.Stack()))
				}
			}()
			tn.runScheduledStream(ctx, &tasks[index], func(piece string) bool {
				row := make([]*schema.Message, len(tasks))
				row[index] = schema.ToolMessage(piece, tasks[index].callID)
				select {
				case chunks <- row:
					return true
				case <-ctx.Done():
					return false
				}
			}, fail, opt.ToolOptions...)
		}(i)
	}
	go func() { wg.Wait(); close(completed) }()
	go func() {
		defer cancel()
		for {
			select {
			case <-ctx.Done():
				writer.CloseWithError(terminal())
				return
			case <-completed:
				writer.CloseWithError(terminal())
				return
			case row := <-chunks:
				if e := terminal(); e != nil {
					writer.CloseWithError(e)
					return
				}
				closed, e := writer.SendContext(ctx, row, nil)
				if closed || e != nil {
					writer.CloseWithError(terminal())
					return
				}
			}
		}
	}()
	return reader, nil
}

// The worker alone receives and closes its source reader. Cancellation stops
// forwarding immediately, but does not race Close against a source Recv. A
// noncooperative constructor/producer retains its lease until it really ends.
func (tn *ToolsNode) runScheduledStream(parent context.Context, task *toolCallTask, emit func(string) bool, fail func(error), opts ...tool.Option) {
	policy := tn.toolPolicies[task.name]
	ctx, cancel := context.WithCancel(parent)
	if policy.Timeout > 0 {
		cancel()
		ctx, cancel = context.WithTimeout(parent, policy.Timeout)
	}
	watcherFinished := make(chan struct{})
	defer func() { close(watcherFinished); cancel() }()
	go func() {
		select {
		case <-watcherFinished:
			return
		case <-ctx.Done():
			select {
			case <-watcherFinished:
				return
			default:
				fail(ctx.Err())
			}
		}
	}()
	lease, e := tn.scheduler.Acquire(ctx, policy.Resource)
	if e != nil {
		fail(e)
		return
	}
	defer lease.Release()
	var source *schema.StreamReader[string]
	defer func() {
		if p := recover(); p != nil {
			fail(safe.NewPanicErr(p, debug.Stack()))
		}
		if source != nil {
			done := source.ProducerDone()
			func() {
				defer func() {
					if p := recover(); p != nil {
						fail(safe.NewPanicErr(p, debug.Stack()))
					}
				}()
				source.Close()
			}()
			<-done
		}
	}()
	if e := ctx.Err(); e != nil {
		fail(e)
		return
	}
	runToolCallTaskByStream(ctx, task, opts...)
	source = task.sOutput
	if task.err != nil {
		fail(fmt.Errorf("failed to stream tool call %s: %w", task.callID, task.err))
		return
	}
	if source == nil {
		fail(fmt.Errorf("BYNS_TOOL_STREAM_REQUIRED: %s", task.name))
		return
	}
	if e := ctx.Err(); e != nil {
		fail(e)
		return
	}
	for {
		piece, e := source.Recv()
		if e == io.EOF {
			return
		}
		if e != nil {
			fail(e)
			return
		}
		if ctx.Err() != nil {
			return
		}
		if !emit(piece) {
			return
		}
	}
}
