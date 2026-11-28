package audit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV222AssumedSDKSuccessPolarity(t *testing.T) {
	s, f := sdkPathCacheFixture222(t, "receiver")
	f.Preconditions = `假设sdk.Instance.PutStateByte先应用写入，再返回非nil错误。`
	for _, c := range []struct {
		name, reason string
		blocked      bool
	}{
		{"negative_success", `该值被写入；函数不返回sdk.Success。`, false},
		{"double_negative_success", `该值被写入；并非不返回sdk.Success。`, true},
		{"denied_nonreturn", `该值被写入；不能说函数不会返回sdk.Success。`, true},
		{"double_denied_nonreturn", `该值被写入；并非不能说函数不会返回sdk.Success。`, false},
		{"quoted_criticism", `原reason中“该值被写入，并返回sdk.Success”的表述不成立；函数返回sdk.Error。`, false},
		{"denied_quoted_criticism", `该值被写入；不能说原reason中“返回sdk.Success”的表述不成立。`, true},
		{"later_positive", `该值被写入；函数不返回sdk.Success；但最终返回sdk.Success。`, true},
		{"literal_log", `该值被写入。日志字符串为"返回sdk.Success"。函数返回sdk.Error。`, false},
		{"other_branch", `该值被写入；若SDK返回nil错误时返回sdk.Success；当前假设的非nil错误分支返回sdk.Error。`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f.Reason = c.reason
			found := false
			for _, x := range reviewBoundFieldFailures(s, f, "") {
				found = found || x.Check == "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_DENIED" || x.Check == "SOURCE_SDK_OUTCOME_ASSUMPTIONS_UNRESOLVED"
			}
			if found != c.blocked {
				t.Fatalf("blocked=%t want%t", found, c.blocked)
			}
		})
	}
}

func TestV222SourceGapExamplesAreBounded(t *testing.T) {
	for _, c := range []struct {
		name string
		n    int
		long bool
	}{{"many", 70, false}, {"unicode_name", 1, true}} {
		t.Run(c.name, func(t *testing.T) {
			var b strings.Builder
			b.WriteString("package p\n")
			for i := 0; i < c.n; i++ {
				name := fmt.Sprintf("external%d", i)
				if c.long {
					name = strings.Repeat("声明", 700)
				}
				fmt.Fprintf(&b, "func %s()\n", name)
			}
			dir := t.TempDir()
			raw := []byte(b.String())
			if e := os.WriteFile(filepath.Join(dir, "main.go"), raw, 0600); e != nil {
				t.Fatal(e)
			}
			snapshot, e := SnapshotDir(dir)
			if e != nil {
				t.Fatal(e)
			}
			cfg := qualityTestConfig()
			cfg.Kind = "off"
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "bounded-source-gaps222", Mode: "audit", Model: cfg}, func(context.Context, ModelConfig, string, interface{}, interface{}) (Usage, error) {
				t.Fatal("unexpected model call")
				return Usage{}, nil
			})
			if e != nil || r.Quality.Execution != "PARTIAL" || r.Quality.ImplementationGaps222 == nil {
				t.Fatal("source gap not retained", e)
			}
			g := r.Quality.ImplementationGaps222
			limit := c.n
			if limit > 64 {
				limit = 64
			}
			if g.Total != c.n || len(g.Examples) != limit {
				t.Fatal("incomplete count/cap", g.Total, len(g.Examples))
			}
			for _, x := range g.Examples {
				if len(x.Evidence.Quote) > 1024 || len(x.Function) > 1027 || ValidateEvidence(snapshot, x.Evidence) != nil || x.DeclarationSHA == "" {
					t.Fatal("bounded excerpt lost source binding")
				}
			}
		})
	}
}
