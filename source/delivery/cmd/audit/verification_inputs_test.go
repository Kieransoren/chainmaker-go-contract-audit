package main

import (
	"byns/audit/audit"
	"byns/delivery/verification"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyCLISeparatesSourceFromMockReportIntegrity(t *testing.T) {
	root := t.TempDir()
	write := func(path string, data []byte) string {
		t.Helper()
		path = filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write(".audit-project", []byte("verification CLI"))
	t.Setenv("AUDIT_PROJECT_ROOT", root)
	source := []byte("package fixture\nfunc Read() string { return \"ok\" }\n")
	src := write("source/main.go", source)
	write("source/README.md", []byte("ignored by the snapshot"))
	store := audit.Store{Root: filepath.Join(root, "outputs/runs")}
	ctx := context.Background()
	r, err := audit.Run(ctx, store, audit.Request{Path: filepath.Dir(src), Project: "CLI verification", Mode: "audit", Model: audit.ModelConfig{Kind: "off"}})
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := store.Load(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	report := write("report.json", raw)
	ledger := audit.MockLedger{Path: filepath.Join(root, "outputs/mockchain/ledger.json")}
	if receipt, err := audit.Submit(ctx, store, r.ID, ledger); err != nil || receipt.Status != "MOCK_CONFIRMED" {
		t.Fatal(receipt, err)
	}
	args := []string{"verify", "--mock", "--id", r.ID, "--report", report, "--source", filepath.Dir(src), "--verify-current-rules"}
	for _, tc := range []struct {
		code           int
		status, source string
	}{{0, "MOCK_MATCH", "MATCH"}, {5, "MISMATCH", "MISMATCH"}} {
		code, out := invokeCorrectionCLI(t, args...)
		var v verification.Result
		if err = json.Unmarshal(out, &v); err != nil || code != tc.code || v.Status != tc.status || v.ReportIntegrity != "MOCK_MATCH" || v.Source != tc.source || v.Rules != "MATCH" {
			t.Fatal(err, code, string(out))
		}
		write("source/main.go", append(append([]byte(nil), source...), ' '))
	}
	if code, _ := invokeCorrectionCLI(t, append(args, "--chain-id", "chain1")...); code != 4 {
		t.Fatalf("ambiguous backend exit = %d", code)
	}
}
