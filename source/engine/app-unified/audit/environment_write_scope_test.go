package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestF9Live038EnvironmentWriteScope(t *testing.T) {
	recorded, path, source := liveF9SourceFixture(t, "environment")
	f := recorded.Quality.Candidates[0].Draft
	p := environmentPayloadPath(source, f)
	if p == nil || p.Reader != "execute" || p.Writer != "persist" || p.EnvKey != "REGION_NAME" || p.InputKey != "body" || p.Separator != "/" || p.Namespace != "records" {
		t.Fatalf("fixture source path not proved: %+v", p)
	}
	if len(p.Evidence) != 7 {
		t.Fatal("incomplete source-reference path")
	}
	for _, e := range p.Evidence {
		if err := ValidateEvidence(source, e); err != nil {
			t.Fatal(err)
		}
	}
	forged := f
	forged.Evidence.Quote += "extra"
	if environmentPayloadPath(source, forged) != nil {
		t.Fatal("stale source location accepted")
	}
	proposal := recorded.Quality.Candidates[0].Proposal
	if proposal == nil {
		t.Fatal("original model proposal missing")
	}
	bad := environmentProjectionFailures(source, f, proposal.Basis, p)
	if len(bad) != 3 || bad[0].Field != "reason" || bad[1].Field != "basis" || bad[2].Field != "preconditions" {
		t.Fatalf("recorded unbounded effect was not located: %+v", bad)
	}
	for _, safe := range []string{
		"可能写入链状态，但源码只证明写请求。",
		"不同账本结果仍须另外核验。",
		"不同的有效环境值改变 PutState 的 payload 参数。实际账本变化未知。",
	} {
		controlled := f
		controlled.Reason = safe
		if len(environmentProjectionFailures(source, controlled, "源码只证明写请求。", p)) != 0 {
			t.Fatalf("scoped statement rejected: %s", safe)
		}
	}
	r, stages := replayLiveF9Source(t, path, recorded)
	if len(stages) != 2 || r.Quality.Execution != "COMPLETE" || len(r.Findings) != 1 || r.Findings[0].Category != "CM-G02" {
		t.Fatalf("host source field repair did not settle: %s %v %+v", r.Quality.Execution, stages, r.Diagnostics)
	}
	final := r.Findings[0]
	if !strings.Contains(final.Reason, "不同的有效 Getenv 返回值") || !strings.Contains(final.Reason, "未观测真实 SDK 执行") ||
		!strings.Contains(final.Preconditions, "未设置和设置为空均保留原输入") || !strings.Contains(final.Preconditions, "错误为 nil") ||
		!strings.Contains(final.Suggestion, "因此不再使用的") {
		t.Fatalf("materialized fields lost source/SDK/ledger separation: %+v", final)
	}
	c := r.Quality.Candidates[0]
	if r.Quality.HostSourceRepair244 == nil || r.Quality.HostSourceRepair244.CallsAdded != 0 || !strings.Contains(c.Basis, "写请求参数及有条件成功响应") ||
		c.SourceFields242 == nil || len(c.SourceFields242.Fields) != 3 {
		t.Fatalf("host decision or original audit text provenance lost: %+v", c)
	}
}

func TestF9Live038EnvironmentWriteScopeControls(t *testing.T) {
	_, fixture, _ := liveF9SourceFixture(t, "environment")
	for _, tc := range []struct{ name, file, before, after string }{
		{"ignored_prefix_value", "service.go", `persist(string(args["key"]),body)`, `persist(string(args["key"]),string(args["body"]))`},
		{"different_success_value", "storage.go", `chain.Success([]byte(value))`, `chain.Success([]byte(key))`},
		{"different_write_value", "storage.go", `PutState("records",key,value)`, `PutState("records",key,key)`},
		{"unproved_guard", "service.go", `if prefix!=""`, `if prefix!="north"`},
		{"cross_file_builtin_shadow", "storage.go", `package contract`, `package contract`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clone := t.TempDir()
			entries, err := os.ReadDir(fixture)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				raw, err := os.ReadFile(filepath.Join(fixture, entry.Name()))
				if err != nil {
					t.Fatal(err)
				}
				if entry.Name() == tc.file {
					if strings.Count(string(raw), tc.before) != 1 {
						t.Fatal("control edit not bound")
					}
					raw = []byte(strings.Replace(string(raw), tc.before, tc.after, 1))
					if tc.name == "cross_file_builtin_shadow" {
						raw = append(raw, []byte("\ntype byte = uint8\n")...)
					}
				}
				if err := os.WriteFile(filepath.Join(clone, entry.Name()), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			session := &unifiedSession{q: Request{Path: clone}, r: Report{Quality: &QualityReport{}}}
			if err := snapshotStage(context.Background(), session); err != nil {
				t.Fatal(err)
			}
			s := session.source
			var f Finding
			for _, file := range s.Manifest.Files {
				if file.Path == "service.go" {
					const quote = `os.Getenv("REGION_NAME")`
					start := strings.Index(string(file.Data), quote)
					line := 1 + strings.Count(string(file.Data[:start]), "\n")
					f = Finding{Category: "CM-G02", Evidence: Evidence{file.Path, start, start + len(quote), line, line, quote}}
				}
			}
			if ValidateEvidence(s, f.Evidence) != nil || environmentPayloadPath(s, f) != nil {
				t.Fatal("unproved value path admitted")
			}
		})
	}
}
