// Copyright 2026 BYNS. Licensed under the Apache License, Version 2.0.
package compose

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
)

func BenchmarkBYNSResourceAdmission(b *testing.B) {
	for _, count := range []int{1, 8} {
		b.Run(fmt.Sprintf("resources-%d", count), func(b *testing.B) {
			limits := map[string]ToolResourceLimit{}
			names := []string{}
			for i := 0; i < count; i++ {
				name := fmt.Sprint(i)
				names = append(names, name)
				limits[name] = ToolResourceLimit{MaxConcurrent: 128, MaxQueued: 4096}
			}
			s, e := NewToolScheduler(limits)
			if e != nil {
				b.Fatal(e)
			}
			defer s.Close()
			var next uint64
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				name := names[(atomic.AddUint64(&next, 1)-1)%uint64(count)]
				for pb.Next() {
					l, e := s.Acquire(context.Background(), name)
					if e != nil {
						b.Error(e)
						return
					}
					l.Release()
				}
			})
			b.StopTimer()
			for _, st := range s.Stats() {
				if st.Active != 0 || st.Acquired != st.Released {
					b.Fatal("lease leaked", st)
				}
			}
		})
	}
}
