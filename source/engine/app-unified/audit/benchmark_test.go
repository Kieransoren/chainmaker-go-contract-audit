package audit

import (
	"fmt"
	"strings"
	"testing"
)

func BenchmarkPatternScan(b *testing.B) {
	var source strings.Builder
	source.WriteString("package p\nimport \"time\"\n")
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&source, "func f%d() int64 {\n return time.Now().Unix()\n}\n", i)
	}
	raw := []byte(source.String())
	s := Snapshot{Manifest: Manifest{Version: "source-manifest/1.0", Files: []File{{Path: "main.go", Data: raw, Size: len(raw), SHA256: Hash(raw)}}}}
	b.ReportAllocs()
	b.SetBytes(int64(len(raw)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		result := Scan(s)
		if len(result.Findings) != 200 {
			b.Fatal("unexpected findings")
		}
	}
}
