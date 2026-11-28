package main

import (
	"byns/audit/audit"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func invokeCorrectionCLI(t *testing.T, args ...string) (int, []byte) {
	t.Helper()
	out, err := os.CreateTemp(t.TempDir(), "cli-output")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	oldArgs, oldOut, oldErr := os.Args, os.Stdout, os.Stderr
	defer func() { os.Args, os.Stdout, os.Stderr = oldArgs, oldOut, oldErr }()
	os.Args, os.Stdout, os.Stderr = append([]string{"audit"}, args...), out, out
	code := run()
	if _, err = out.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	return code, raw
}

func TestCorrectContentCLIImmutableSourceBoundAndAttributed(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".audit-project"), []byte("owned local CLI test"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUDIT_PROJECT_ROOT", root)
	source := filepath.Join(root, "input")
	os.Mkdir(source, 0700)
	os.WriteFile(filepath.Join(source, "main.go"), []byte("package p\nimport \"time\"\nfunc f()int64{return time.Now().Unix()}\n"), 0600)
	store := audit.Store{Root: filepath.Join(root, "outputs", "runs")}
	r, err := audit.Run(context.Background(), store, audit.Request{Path: source, Project: "local editorial CLI", Mode: "audit", Model: audit.ModelConfig{Kind: "mock"}})
	if err != nil || len(r.Findings) == 0 {
		t.Fatal(err, "fixture has no finding")
	}
	_, oldBytes, _ := store.Load(r.ID)
	q := audit.CorrectionRequest{FindingID: r.Findings[0].ID, Field: "reason", Text: "源码时钟参与返回值，部署效果未验证。", Basis: "对照冻结源码", Actor: "DEVELOPMENT_ASSISTANT", SourceDigest: r.SourceDigest}
	file := filepath.Join(root, "correction.json")
	os.WriteFile(file, audit.JSON(q), 0600)
	code, raw := invokeCorrectionCLI(t, "correct-content", "--id", r.ID, "--file", file)
	var result map[string]string
	if code != 0 || json.Unmarshal(raw, &result) != nil {
		t.Fatal(code, string(raw))
	}
	next, _, err := store.Load(result["report_id"])
	if err != nil || next.Supersedes != r.ID || next.Findings[0].Reason != q.Text || result["actor"] != q.Actor || result["operation"] != "LOCAL_EDITORIAL_REVISION" {
		t.Fatal(err, result)
	}
	_, unchanged, _ := store.Load(r.ID)
	if !bytes.Equal(oldBytes, unchanged) || !reflect.DeepEqual(next.Quality.Calls, r.Quality.Calls) || !reflect.DeepEqual(next.Quality.Candidates, r.Quality.Candidates) {
		t.Fatal("original report/model trace changed")
	}
	if next.Gate != "REVIEW_REQUIRED" || next.Quality.Semantics != "UNREVIEWED" || next.Findings[0].Review != r.Findings[0].Review || len(next.ContentCorrections) != 1 || next.ContentCorrections[0].Actor != q.Actor {
		t.Fatal("edit promoted to approval")
	}
	view, err := os.ReadFile(result["reading_view"])
	if err != nil || !strings.Contains(string(view), "文字修订作者：DEVELOPMENT_ASSISTANT") {
		t.Fatal("missing attribution", err)
	}

	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"unknown-property", bytes.Replace(audit.JSON(q), []byte(`"reason"`), []byte(`"reason","undeclared":true`), 1)},
		{"wrong-source", bytes.Replace(audit.JSON(q), []byte(q.SourceDigest), []byte(strings.Repeat("0", 64)), 1)},
		{"category-change", bytes.Replace(audit.JSON(q), []byte(`"reason"`), []byte(`"category"`), 1)},
		{"missing-actor", bytes.Replace(audit.JSON(q), []byte(q.Actor), nil, 1)},
		{"trailing-document", append(audit.JSON(q), []byte("{}")...)},
		{"oversized", bytes.Repeat([]byte(" "), 64*1024+1)},
		{"invalid-utf8", append(audit.JSON(q), 0xff)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			os.WriteFile(file, tc.raw, 0600)
			before, _ := store.List()
			code, _ := invokeCorrectionCLI(t, "correct-content", "--id", r.ID, "--file", file)
			after, _ := store.List()
			if code != 4 || !reflect.DeepEqual(before, after) {
				t.Fatal("rejected edit changed store", code)
			}
		})
	}
}
