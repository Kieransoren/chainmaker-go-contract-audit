// Copyright 2026 BYNS. Licensed under the Apache License, Version 2.0.
package compose

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Hold the mutex while cancelling so the waiters cannot clean themselves up.
// This forces the cancellation/handoff interleaving, without timing guesses.
func TestBYNSCancelledHeadSkippedBeforeHandoff(t *testing.T) {
	s := newTestScheduler(t, 3)
	held, _ := s.Acquire(context.Background(), "sdk")
	ctx, cancel := context.WithCancel(context.Background())
	bad := make(chan error, 1)
	good := make(chan *ToolResourceLease, 1)
	go func() {
		l, e := s.Acquire(ctx, "sdk")
		if l != nil {
			l.Release()
		}
		bad <- e
	}()
	schedulerAwait(t, func() bool { return s.Stats()["sdk"].Queued == 1 })
	go func() { l, _ := s.Acquire(context.Background(), "sdk"); good <- l }()
	schedulerAwait(t, func() bool { return s.Stats()["sdk"].Queued == 2 })
	s.resources["sdk"].mu.Lock()
	cancel()
	// Release is deliberately performed under the same lock; consume the once.
	held.once.Do(func() { s.release(held.resource, held.acquired) })
	st := s.resources["sdk"].stats
	if st.Acquired != 2 || st.CancelledWhileQueued != 1 || st.Queued != 0 || st.Active != 1 {
		s.resources["sdk"].mu.Unlock()
		t.Fatalf("cancelled lease granted or live waiter blocked: %+v", st)
	}
	s.resources["sdk"].mu.Unlock()
	if e := <-bad; !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	l := <-good
	if l == nil {
		t.Fatal("live FIFO successor rejected")
	}
	l.Release()
	held.Release()
	st = s.Stats()["sdk"]
	if st.Active != 0 || st.Acquired != st.Released || st.QueueWaitSamples != 2 || st.QueueWaitNS <= 0 || st.LeaseHoldNS <= 0 {
		t.Fatalf("bad accounting: %+v", st)
	}
}

func TestBYNSCancelledWaiterPrunedBeforeQueueFull(t *testing.T) {
	s := newTestScheduler(t, 1)
	held, _ := s.Acquire(context.Background(), "sdk")
	defer held.Release()
	ctx, cancel := context.WithCancel(context.Background())
	// Insert a waiter directly to represent a paused Acquire goroutine.
	w := &resourceWaiter{ctx: ctx, queued: time.Now(), ready: make(chan struct{})}
	s.resources["sdk"].mu.Lock()
	r := s.resources["sdk"]
	w.element = r.queue.PushBack(w)
	r.stats.Queued++
	s.resources["sdk"].mu.Unlock()
	cancel()
	live, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	done := make(chan error, 1)
	go func() {
		l, e := s.Acquire(live, "sdk")
		if l != nil {
			l.Release()
		}
		done <- e
	}()
	schedulerAwait(t, func() bool { st := s.Stats()["sdk"]; return st.CancelledWhileQueued == 1 && st.Queued == 1 })
	held.Release()
	if e := <-done; e != nil {
		t.Fatal("stale cancellation caused false queue-full", e)
	}
	st := s.Stats()["sdk"]
	if st.QueueRejected != 0 || st.Active != 0 || st.Queued != 0 || st.Acquired != st.Released {
		t.Fatal(st)
	}
}
