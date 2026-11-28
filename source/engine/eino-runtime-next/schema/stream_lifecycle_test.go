// Copyright 2026 BYNS. Licensed under the Apache License, Version 2.0.
package schema

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

func TestBYNSProducerDoneIsNotConsumerClose(t *testing.T) {
	r, w := Pipe[string](1)
	done := r.ProducerDone()
	r.Close()
	select {
	case <-done:
		t.Fatal("consumer close falsely acknowledged producer")
	default:
	}
	w.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("producer done missing")
	}
}
func TestBYNSCompletionThroughConvertCopyAndMerge(t *testing.T) {
	source, w := Pipe[int](1)
	converted := StreamReaderWithConvert(source, func(i int) (string, error) { return "x", nil })
	children := converted.Copy(2)
	r2, w2 := Pipe[string](1)
	merged := MergeStreamReaders([]*StreamReader[string]{children[0], r2})
	done := merged.ProducerDone()
	w.Close()
	select {
	case <-done:
		t.Fatal("merge ignored second producer")
	default:
	}
	w2.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("merged producer completion missing")
	}
	merged.Close()
	children[1].Close()
}
func TestBYNSTerminalErrorSurvivesMerge(t *testing.T) {
	cause := errors.New("producer failed")
	a, aw := Pipe[string](1)
	b, bw := Pipe[string](1)
	aw.CloseWithError(cause)
	bw.Close()
	r := MergeStreamReaders([]*StreamReader[string]{a, b})
	defer r.Close()
	if _, e := r.Recv(); !errors.Is(e, cause) {
		t.Fatal("terminal failure lost in merge", e)
	}
	if _, e := r.Recv(); e != io.EOF {
		t.Fatal(e)
	}
}
func TestBYNSLifecycleCloseIsIdempotentAndSendCancellable(t *testing.T) {
	closes := 0
	r, w := PipeWithLifecycle[string](0, func() { closes++ }, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := w.SendContext(ctx, "blocked", nil); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	r.Close()
	r.Close()
	if closes != 1 {
		t.Fatal(closes)
	}
	w.Close()
}
