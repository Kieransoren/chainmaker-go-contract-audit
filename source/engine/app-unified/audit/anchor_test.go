package audit

import (
	"byns/audit/registry"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestMockLedgerPreservesHistoricalRuleEngineMetadata(t *testing.T) {
	kv := registry.Memory{}
	reg := registry.Registry{KV: kv}
	subject := Hash([]byte("MOCK-NOT-A-CHAIN-IDENTITY"))
	c := registry.Context{Subject: subject, TxID: "old", Timestamp: "1"}
	reg.Init(c)
	reg.Handle(c, "setPublisher", JSON(registry.Request{Subject: subject, Enabled: true}))
	oldDigest, oldEngine := Hash([]byte("old rules")), Hash([]byte("old engine"))
	if _, e := reg.Handle(c, "registerRuleSet", JSON(registry.Request{ID: "chainmaker-go", Version: "0.1.0", Digest: oldDigest, EngineDigest: oldEngine})); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "mock.json")
	if e := AtomicWrite(path, JSON(kv)); e != nil {
		t.Fatal(e)
	}
	ledger := MockLedger{Path: path}
	a := registry.Anchor{ReportID: NewID(), ReportHash: Hash([]byte("old report")), SourceDigest: Hash([]byte("source")), RulesetID: "chainmaker-go", RulesetVersion: "0.1.0", RuleDigest: oldDigest, Schema: SchemaVersion, AnalysisStatus: "PATTERN_SCAN_COMPLETE"}
	if _, e := ledger.Submit(context.Background(), a); e != nil {
		t.Fatal("old rules cannot anchor after app upgrade", e)
	}
	saved, e := ledger.state()
	if e != nil {
		t.Fatal(e)
	}
	raw, e := (registry.Registry{KV: saved}).Handle(c, "getRuleSet", JSON(registry.Request{ID: "chainmaker-go", Version: "0.1.0"}))
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Contains(raw, []byte(oldEngine)) {
		t.Fatal("historical engine metadata changed")
	}
}

type unknownLedger struct{ writes int }

func (l *unknownLedger) Name() string { return "test" }
func (l *unknownLedger) Query(context.Context, string) (registry.Anchor, error) {
	return registry.Anchor{}, fmt.Errorf("timeout")
}
func (l *unknownLedger) Submit(context.Context, registry.Anchor) (registry.Anchor, error) {
	l.writes++
	return registry.Anchor{}, nil
}
func TestUnknownQueryNeverStartsWrite(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "main.go"), []byte("package p"), 0600)
	store := Store{filepath.Join(t.TempDir(), "runs")}
	r, err := Run(context.Background(), store, Request{Path: d, Project: "unknown", Mode: "rule"})
	if err != nil {
		t.Fatal(err)
	}
	ledger := &unknownLedger{}
	receipt, err := Submit(context.Background(), store, r.ID, ledger)
	if err != nil || receipt.Status != "UNKNOWN" || ledger.writes != 0 {
		t.Fatalf("%+v %v writes=%d", receipt, err, ledger.writes)
	}
}

type lostAckLedger struct {
	stored *registry.Anchor
	writes int
}

func (l *lostAckLedger) Name() string { return "test-simulated" }
func (l *lostAckLedger) Query(context.Context, string) (registry.Anchor, error) {
	if l.stored == nil {
		return registry.Anchor{}, fmt.Errorf("NOT_FOUND")
	}
	return *l.stored, nil
}
func (l *lostAckLedger) Submit(_ context.Context, a registry.Anchor) (registry.Anchor, error) {
	l.writes++
	l.stored = &a
	return a, fmt.Errorf("acknowledgement lost")
}
func TestLostAcknowledgementReconcilesWithoutDuplicateWrite(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "main.go"), []byte("package p"), 0600)
	store := Store{filepath.Join(t.TempDir(), "runs")}
	r, e := Run(context.Background(), store, Request{Path: d, Project: "reconcile", Mode: "rule"})
	if e != nil {
		t.Fatal(e)
	}
	l := &lostAckLedger{}
	first, e := Submit(context.Background(), store, r.ID, l)
	if e != nil || first.Status != "UNKNOWN" || l.writes != 1 {
		t.Fatal(first, e)
	}
	second, e := Submit(context.Background(), store, r.ID, l)
	if e != nil || second.Status != "CONFIRMED" || l.writes != 1 {
		t.Fatal(second, e, l.writes)
	}
}
func TestParseFailureCannotBePublished(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "main.go"), []byte("package p;func broken( {"), 0600)
	store := Store{filepath.Join(t.TempDir(), "runs")}
	r, e := Run(context.Background(), store, Request{Path: d, Project: "broken", Mode: "rule"})
	if e != nil {
		t.Fatal(e)
	}
	l := &lostAckLedger{}
	if _, e = Submit(context.Background(), store, r.ID, l); e == nil || l.writes != 0 {
		t.Fatal("parse failure published", e)
	}
}
