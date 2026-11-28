// Copyright 2026 BYNS. Licensed under the Apache License, Version 2.0.
package compose

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestBYNSResourceLockIsolationAndConcurrentClose(t *testing.T) {
	s := newTestScheduler(t, 2)
	r := s.resources["sdk"]
	r.mu.Lock()
	done := make(chan error, 1)
	go func() {
		l, e := s.Acquire(context.Background(), "read")
		if l != nil {
			l.Release()
		}
		done <- e
	}()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		r.mu.Unlock()
		t.Fatal("unrelated resource blocked by SDK lock")
	}
	closed := make(chan struct{})
	closedAgain := make(chan struct{})
	go func() { s.Close(); close(closed) }()
	schedulerAwait(t, func() bool { return atomic.LoadUint32(&s.closed) != 0 })
	go func() { s.Close(); close(closedAgain) }()
	if _, e := s.Acquire(context.Background(), "read"); !errors.Is(e, ErrToolSchedulerClosed) {
		r.mu.Unlock()
		t.Fatal(e)
	}
	select {
	case <-closedAgain:
		r.mu.Unlock()
		t.Fatal("second Close returned before cleanup")
	default:
	}
	r.mu.Unlock()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close stuck")
	}
	select {
	case <-closedAgain:
	case <-time.After(time.Second):
		t.Fatal("second Close stuck")
	}
	for _, st := range s.Stats() {
		if st.Active != 0 || st.Queued != 0 || st.Acquired != st.Released {
			t.Fatal(st)
		}
	}
}
