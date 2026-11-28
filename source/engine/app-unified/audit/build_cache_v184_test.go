package audit

import (
	"bytes"
	"sort"
	"sync"
	"testing"
)

// Independently retain the historical byte format, including empty delimiters.
// The cache may not hash a filename list or per-file digests instead of bytes.
func originalEmbeddedDigestForTest() string {
	entries, _ := engineSources.ReadDir(".")
	names := []string{}
	for _, entry := range entries {
		if !entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	var buffer bytes.Buffer
	for _, name := range names {
		raw, _ := engineSources.ReadFile(name)
		buffer.WriteString(name)
		buffer.WriteByte(0)
		buffer.Write(raw)
		buffer.WriteByte(0)
	}
	return Hash(buffer.Bytes())
}

func TestV184DigestMatchesOriginalFormatAndConcurrentReaders(t *testing.T) {
	want := originalEmbeddedDigestForTest()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := EngineDigest(); got != want || len(got) != 64 {
				t.Errorf("embedded source binding changed: %s vs %s", got, want)
			}
		}()
	}
	wg.Wait()
}

func TestV184WarmDigestHasNoPerRequestAllocation(t *testing.T) {
	EngineDigest()
	if n := testing.AllocsPerRun(5, func() { EngineDigest() }); n != 0 {
		t.Fatalf("fixed build metadata reallocated on every request: %.0f", n)
	}
}

func BenchmarkV184DigestOriginal(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if len(originalEmbeddedDigestForTest()) != 64 {
			b.Fatal("digest missing")
		}
	}
}

func BenchmarkV184DigestCached(b *testing.B) {
	EngineDigest()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if len(EngineDigest()) != 64 {
			b.Fatal("digest missing")
		}
	}
}

func BenchmarkV184DigestColdStreamed(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if len(calculateEmbeddedDigest()) != 64 {
			b.Fatal("digest missing")
		}
	}
}

func BenchmarkV184DigestParallel(b *testing.B) {
	EngineDigest()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if len(EngineDigest()) != 64 {
				b.Fatal("digest missing")
			}
		}
	})
}
