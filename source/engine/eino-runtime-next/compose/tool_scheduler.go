// Copyright 2026 BYNS. Licensed under the Apache License, Version 2.0.
package compose

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrToolQueueFull                  = errors.New("BYNS_TOOL_RESOURCE_QUEUE_FULL")
	ErrToolSchedulerClosed            = errors.New("BYNS_TOOL_SCHEDULER_CLOSED")
	ErrUnknownToolResource            = errors.New("BYNS_UNKNOWN_TOOL_RESOURCE")
	ErrScheduledToolStreamUnsupported = errors.New("BYNS_SCHEDULED_TOOL_STREAM_UNSUPPORTED")
)

// ToolResourceLimit bounds leases and waiters across every ToolsNode sharing a
// scheduler. It is a process-local concurrency limit, not a distributed lock.
type ToolResourceLimit struct {
	MaxConcurrent int
	MaxQueued     int
}

// ToolExecutionPolicy is supplied by the application, never by model arguments.
// Timeout includes queueing and execution; cancellation is cooperative.
type ToolExecutionPolicy struct {
	Resource string
	Timeout  time.Duration
}

// ToolResourceStats counts leases (not verified external side effects). A tool
// that ignores cancellation retains its lease until its Invoke returns.
type ToolResourceStats struct {
	Active               int    `json:"active"`
	Queued               int    `json:"queued"`
	PeakActive           int    `json:"peak_active"`
	PeakQueued           int    `json:"peak_queued"`
	Acquired             uint64 `json:"acquired"`
	Released             uint64 `json:"released"`
	QueueRejected        uint64 `json:"queue_rejected"`
	CancelledWhileQueued uint64 `json:"cancelled_while_queued"`
	ClosedRejected       uint64 `json:"closed_rejected"`
	QueueWaitSamples     uint64 `json:"queue_wait_samples"`
	QueueWaitNS          int64  `json:"queue_wait_ns"`
	MaxQueueWaitNS       int64  `json:"max_queue_wait_ns"`
	LeaseHoldNS          int64  `json:"lease_hold_ns"`
	MaxLeaseHoldNS       int64  `json:"max_lease_hold_ns"`
}
type resourceWaiter struct {
	ctx      context.Context
	queued   time.Time
	acquired time.Time
	ready    chan struct{}
	element  *list.Element
	granted  bool
	err      error
}
type toolResource struct {
	mu    sync.Mutex
	limit ToolResourceLimit
	queue list.List
	stats ToolResourceStats
}

// ToolScheduler provides bounded FIFO admission per named resource. Resources
// and capacities are immutable. Independent resources use independent locks.
// Stats returns per-resource consistent copies, not a global atomic snapshot.
// No tool/input data is kept.
type ToolScheduler struct {
	resources map[string]*toolResource
	closed    uint32
	closeOnce sync.Once
}
type ToolResourceLease struct {
	scheduler *ToolScheduler
	resource  *toolResource
	once      sync.Once
	acquired  time.Time
}

func NewToolScheduler(limits map[string]ToolResourceLimit) (*ToolScheduler, error) {
	if len(limits) == 0 {
		return nil, fmt.Errorf("BYNS_TOOL_RESOURCES_REQUIRED")
	}
	s := &ToolScheduler{resources: map[string]*toolResource{}}
	for name, limit := range limits {
		if name == "" || limit.MaxConcurrent < 1 || limit.MaxQueued < 0 {
			return nil, fmt.Errorf("BYNS_TOOL_RESOURCE_LIMIT_INVALID")
		}
		s.resources[name] = &toolResource{limit: limit}
	}
	return s, nil
}
func (s *ToolScheduler) hasResource(name string) bool {
	_, ok := s.resources[name]
	return ok
}
func (s *ToolScheduler) Stats() map[string]ToolResourceStats {
	out := make(map[string]ToolResourceStats, len(s.resources))
	for name, r := range s.resources {
		r.mu.Lock()
		out[name] = r.stats
		r.mu.Unlock()
	}
	return out
}
func (s *ToolScheduler) grant(r *toolResource) time.Time {
	r.stats.Active++
	r.stats.Acquired++
	if r.stats.Active > r.stats.PeakActive {
		r.stats.PeakActive = r.stats.Active
	}
	return time.Now()
}
func (s *ToolScheduler) dequeue(r *toolResource, w *resourceWaiter) {
	r.queue.Remove(w.element)
	w.element = nil
	r.stats.Queued--
	ns := time.Since(w.queued).Nanoseconds()
	r.stats.QueueWaitSamples++
	r.stats.QueueWaitNS += ns
	if ns > r.stats.MaxQueueWaitNS {
		r.stats.MaxQueueWaitNS = ns
	}
}

// Reap cancelled waiters while holding the scheduler lock. Their goroutines
// may not have handled ctx.Done yet; a cancelled waiter must not consume queue
// capacity or receive a lease before a live FIFO successor.
func (s *ToolScheduler) discardCancelled(r *toolResource) {
	for e := r.queue.Front(); e != nil; {
		next := e.Next()
		w := e.Value.(*resourceWaiter)
		if err := w.ctx.Err(); err != nil {
			s.dequeue(r, w)
			r.stats.CancelledWhileQueued++
			w.err = err
			close(w.ready)
		}
		e = next
	}
}
func (s *ToolScheduler) release(r *toolResource, acquired time.Time) {
	ns := time.Since(acquired).Nanoseconds()
	r.stats.LeaseHoldNS += ns
	if ns > r.stats.MaxLeaseHoldNS {
		r.stats.MaxLeaseHoldNS = ns
	}
	r.stats.Active--
	r.stats.Released++
	if atomic.LoadUint32(&s.closed) == 0 {
		s.discardCancelled(r)
	}
	if atomic.LoadUint32(&s.closed) == 0 && r.queue.Len() > 0 {
		front := r.queue.Front()
		w := front.Value.(*resourceWaiter)
		s.dequeue(r, w)
		w.acquired = s.grant(r)
		w.granted = true
		close(w.ready)
	}
}
func (l *ToolResourceLease) Release() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		l.resource.mu.Lock()
		defer l.resource.mu.Unlock()
		l.scheduler.release(l.resource, l.acquired)
	})
}
func (s *ToolScheduler) Acquire(ctx context.Context, name string) (*ToolResourceLease, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	r, ok := s.resources[name]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownToolResource, name)
	}
	r.mu.Lock()
	if atomic.LoadUint32(&s.closed) != 0 {
		r.stats.ClosedRejected++
		r.mu.Unlock()
		return nil, ErrToolSchedulerClosed
	}
	if err := ctx.Err(); err != nil {
		r.mu.Unlock()
		return nil, err
	}
	s.discardCancelled(r)
	if r.stats.Active < r.limit.MaxConcurrent && r.queue.Len() == 0 {
		acquired := s.grant(r)
		r.mu.Unlock()
		return &ToolResourceLease{scheduler: s, resource: r, acquired: acquired}, nil
	}
	if r.queue.Len() >= r.limit.MaxQueued {
		r.stats.QueueRejected++
		r.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrToolQueueFull, name)
	}
	w := &resourceWaiter{ctx: ctx, queued: time.Now(), ready: make(chan struct{})}
	w.element = r.queue.PushBack(w)
	r.stats.Queued++
	if r.stats.Queued > r.stats.PeakQueued {
		r.stats.PeakQueued = r.stats.Queued
	}
	r.mu.Unlock()
	select {
	case <-w.ready:
		r.mu.Lock()
		err := w.err
		granted := w.granted
		r.mu.Unlock()
		if err != nil {
			return nil, err
		}
		if !granted {
			return nil, fmt.Errorf("BYNS_RESOURCE_HANDOFF_INVALID")
		}
		lease := &ToolResourceLease{scheduler: s, resource: r, acquired: w.acquired}
		if e := ctx.Err(); e != nil {
			lease.Release()
			return nil, e
		}
		return lease, nil
	case <-ctx.Done():
		r.mu.Lock()
		if w.granted {
			s.release(r, w.acquired)
		} else if w.element != nil {
			s.dequeue(r, w)
			r.stats.CancelledWhileQueued++
		}
		r.mu.Unlock()
		return nil, ctx.Err()
	}
}

// Close rejects new and waiting acquisitions. Existing tools keep their leases
// and finish/cancel through their own contexts; Close does not kill goroutines.
func (s *ToolScheduler) Close() {
	s.closeOnce.Do(func() {
		atomic.StoreUint32(&s.closed, 1)
		for _, r := range s.resources {
			r.mu.Lock()
			for r.queue.Len() > 0 {
				e := r.queue.Front()
				w := e.Value.(*resourceWaiter)
				s.dequeue(r, w)
				r.stats.ClosedRejected++
				w.err = ErrToolSchedulerClosed
				close(w.ready)
			}
			r.mu.Unlock()
		}
	})
}
