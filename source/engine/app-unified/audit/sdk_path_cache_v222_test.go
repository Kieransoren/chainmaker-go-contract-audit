package audit

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func sdkPathCacheFixture222(tb testing.TB, kind string) (Snapshot, Finding) {
	tb.Helper()
	imports := `import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"os")`
	body := `func fee()string{return os.Getenv("ZONE")};func record(raw string)protogo.Response{return persist(fee()+raw)};func persist(value string)protogo.Response{if e:=sdk.Instance.PutState("n","k",value);e!=nil{return sdk.Error(e.Error())};return sdk.Success([]byte(value))}`
	quote, category := `os.Getenv("ZONE")`, "CM-G02"
	if kind == "receiver" {
		imports = `import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")`
		body = `type C struct{};func(*C)Save(raw string)protogo.Response{e:=sdk.Instance.PutStateByte("n","k",[]byte(raw));if e!=nil{return sdk.Error("write")};sdk.Instance.Debugf("after");return sdk.Success([]byte(raw))}`
		quote = "PutStateByte"
		category = "CM-G05"
	}
	raw := []byte("package p\n" + imports + "\n" + body)
	dir := tb.TempDir()
	if e := os.WriteFile(filepath.Join(dir, "main.go"), raw, 0600); e != nil {
		tb.Fatal(e)
	}
	s, e := SnapshotDir(dir)
	if e != nil {
		tb.Fatal(e)
	}
	s.sdkPaths222 = true
	s.sourceDependencies216 = true
	s.sourceFixes217 = true
	s.closedFlows211 = true
	s.closedFlowAnalysis211 = buildClosedFlows211(s)
	s.sdkPathIndex222 = buildSDKPathIndex222(s)
	at := strings.Index(string(raw), quote)
	line := strings.Count(string(raw[:at]), "\n") + 1
	f := Finding{Category: category, Evidence: Evidence{File: "main.go", Start: at, End: at + len(quote), StartLine: line, EndLine: line, Quote: quote}}
	return s, f
}
func TestV222SDKPathCacheAndFourReaders(t *testing.T) {
	for _, kind := range []string{"fee", "receiver"} {
		t.Run(kind, func(t *testing.T) {
			s, f := sdkPathCacheFixture222(t, kind)
			d := sourceSDKDependency216(s, f)
			if d == nil {
				t.Fatal("path missing")
			}
			want := d.ID
			rebuilt := s
			rebuilt.sdkPathIndex222 = buildSDKPathIndex222(s)
			other := sourceSDKDependency216(rebuilt, f)
			if other == nil || other.ID != want {
				t.Fatal("cache changed proof bytes")
			}
			var group sync.WaitGroup
			for i := 0; i < 4; i++ {
				group.Add(1)
				go func() {
					defer group.Done()
					for j := 0; j < 10; j++ {
						v := sourceSDKDependency216(s, f)
						if v == nil || v.ID != want {
							t.Error("shared immutable index changed proof")
						}
					}
				}()
			}
			group.Wait()
		})
	}
}
func BenchmarkV222SDKPathCache(b *testing.B) {
	for _, kind := range []string{"fee", "receiver"} {
		b.Run(kind, func(b *testing.B) {
			s, f := sdkPathCacheFixture222(b, kind)
			d := sourceSDKDependency216(s, f)
			if d == nil {
				b.Fatal("path missing")
			}
			want := d.ID
			for _, rebuild := range []bool{false, true} {
				name := "cached"
				if rebuild {
					name = "reparse"
				}
				b.Run(name, func(b *testing.B) {
					b.ReportAllocs()
					for i := 0; i < b.N; i++ {
						v := s
						if rebuild {
							v.sdkPathIndex222 = buildSDKPathIndex222(v)
						}
						out := sourceSDKDependency216(v, f)
						if out == nil || out.ID != want {
							b.Fatal("cached/reparsed proof differs")
						}
					}
				})
			}
		})
	}
}
