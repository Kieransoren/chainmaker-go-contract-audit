package compose

import (
	"context"
	"github.com/cloudwego/eino/schema"
	"io"
	"testing"
	"time"
)

func TestBYNSStreamingCompiledGraphPreservesResults(t *testing.T) {
	ctx := context.Background()
	s := newTestScheduler(t, 4)
	f := &lifecycleFixture{"a", func(context.Context) (*schema.StreamReader[string], error) {
		return schema.StreamReaderFromArray([]string{"evi", "dence"}), nil
	}}
	n := lifecycleNode(t, s, time.Second, f)
	g := NewGraph[*schema.Message, []*schema.Message]()
	if e := g.AddToolsNode("tools", n); e != nil {
		t.Fatal(e)
	}
	if e := g.AddEdge(START, "tools"); e != nil {
		t.Fatal(e)
	}
	if e := g.AddEdge("tools", END); e != nil {
		t.Fatal(e)
	}
	compiled, e := g.Compile(ctx)
	if e != nil {
		t.Fatal(e)
	}
	r, e := compiled.Stream(ctx, schedulerMessage("a"))
	if e != nil {
		t.Fatal(e)
	}
	value, e := readStream(t, r)
	if e != io.EOF || value != "evidence" {
		t.Fatal(value, e)
	}
	// Graph adapters can finish forwarding after source completion; wait for the
	// actual resource accounting rather than treating client Close as cleanup.
	deadline := time.Now().Add(time.Second)
	for s.Stats()["sdk"].Active != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	st := s.Stats()["sdk"]
	if st.Active != 0 || st.Acquired != 1 || st.Released != 1 {
		t.Fatal(st)
	}
}
