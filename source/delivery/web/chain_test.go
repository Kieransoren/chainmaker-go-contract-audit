package web

import (
	"byns/audit/audit"
	"byns/audit/chainbridge"
	"byns/audit/registry"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type chainFixture struct {
	record     registry.Anchor
	proof      audit.ChainEvidence
	identity   chainbridge.RegistryIdentity
	lookupErr  error
	proofErr   error
	queries    int
	proofs     int
	writes     int
	identities int
	blocking   chan struct{}
}

func (*chainFixture) Name() string { return "chainmaker-sdk" }
func (f *chainFixture) Query(ctx context.Context, _ string) (registry.Anchor, error) {
	f.queries++
	if f.blocking != nil {
		close(f.blocking)
		<-ctx.Done()
		return registry.Anchor{}, ctx.Err()
	}
	return f.record, f.lookupErr
}
func (f *chainFixture) Submit(_ context.Context, a registry.Anchor) (registry.Anchor, error) {
	f.writes++
	a.Publisher, a.TxID, a.Timestamp = f.record.Publisher, f.record.TxID, f.record.Timestamp
	f.record = a
	f.lookupErr = nil
	return a, nil
}
func (f *chainFixture) EvidenceFor(_ context.Context, a registry.Anchor) (audit.ChainEvidence, error) {
	f.proofs++
	if a != f.record {
		return audit.ChainEvidence{}, errors.New("proof record differs")
	}
	return f.proof, f.proofErr
}
func (f *chainFixture) Identity(_ context.Context, version string) (chainbridge.RegistryIdentity, error) {
	f.identities++
	if version != f.identity.RuleSet.Version {
		return chainbridge.RegistryIdentity{}, errors.New("wrong version")
	}
	return f.identity, nil
}

func configuredChainFixture(t *testing.T) (*Server, *chainFixture, audit.Report, []byte) {
	t.Helper()
	input := t.TempDir()
	if err := os.WriteFile(filepath.Join(input, "main.go"), []byte("package fixture\nfunc Read() string { return \"ok\" }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	store := audit.Store{Root: t.TempDir()}
	r, err := audit.Run(context.Background(), store, audit.Request{Path: input, Project: "chain proof fixture", Mode: "audit", Model: audit.ModelConfig{Kind: "off"}})
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := store.Load(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	a := audit.AnchorFrom(r, raw)
	a.Publisher, a.TxID, a.Timestamp = "fixture-publisher", "fixture-transaction", "1"
	proof := audit.ChainEvidence{ChainID: "chain1", Contract: "audit_fixture", TxID: a.TxID, BlockHeight: 29, BlockHash: strings.Repeat("a", 64)}
	identity := chainbridge.RegistryIdentity{ChainID: proof.ChainID, Contract: proof.Contract,
		RuleSet: registry.RuleSet{ID: r.RulesetID, Version: r.RulesetVersion, Digest: r.RuleDigest, EngineDigest: r.EngineDigest, Active: true}}
	f := &chainFixture{record: a, proof: proof, identity: identity}
	s := New(store, t.TempDir())
	s.ChainID, s.ChainContract, s.RealLedger = proof.ChainID, proof.Contract, f
	return s, f, r, raw
}

func postChainFixture(s *Server, ctx context.Context, route string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", route, bytes.NewReader(body)).WithContext(ctx)
	req.Host = "127.0.0.1:8787"
	req.Header.Set("X-Audit-Token", s.Token)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	return w
}

func TestChainSubmissionReportsMissingRelatedAnchor(t *testing.T) {
	_, fixture, report, raw := configuredChainFixture(t)
	anchor := audit.AnchorFrom(report, raw)
	anchor.Supersedes = strings.Repeat("a", 32)
	fixture.lookupErr = errors.New("NOT_FOUND")
	operation := &chainOperation{ledger: fixture, expected: &anchor}
	_, err := operation.Submit(context.Background(), anchor)
	if err == nil || err.Error() != "CHAIN_RELATED_ANCHOR_REQUIRED" || fixture.writes != 0 {
		t.Fatalf("missing dependency did not stop the write: err=%v writes=%d", err, fixture.writes)
	}
	reply := httptest.NewRecorder()
	if !operation.relatedAnchorError(reply) || reply.Code != 409 {
		t.Fatalf("unexpected response: %d %s", reply.Code, reply.Body.String())
	}
	var output map[string]string
	if err := json.Unmarshal(reply.Body.Bytes(), &output); err != nil || output["related_report_id"] != anchor.Supersedes {
		t.Fatalf("unexpected related report: %s", reply.Body.String())
	}
}

func TestChainSDKSlotSharedByWritesAndBothVerificationRoutes(t *testing.T) {
	s, f, r, raw := configuredChainFixture(t)
	f.blocking = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan *httptest.ResponseRecorder, 1)
	route := "/api/reports/" + r.ID
	upload := audit.JSON(map[string]string{"report_id": r.ID, "raw": string(raw), "backend": "chainmaker-sdk"})
	go func() { done <- postChainFixture(s, ctx, "/api/verifications", upload) }()
	select {
	case <-f.blocking:
	case <-time.After(3 * time.Second):
		t.Fatal("verification did not enter SDK gate")
	}
	for _, path := range []string{route + "/chain-verify", route + "/chain-anchor"} {
		w := postChainFixture(s, context.Background(), path, nil)
		if w.Code != 409 || !strings.Contains(w.Body.String(), "CHAIN_SDK_BUSY") {
			t.Fatal(path, w.Code, w.Body.String())
		}
	}
	cancel()
	select {
	case w := <-done:
		if !strings.Contains(w.Body.String(), "UNAVAILABLE") {
			t.Fatal(w.Body.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("canceled verification did not release SDK gate")
	}
	f.blocking = nil
	if w := postChainFixture(s, context.Background(), route+"/chain-verify", nil); w.Code != 200 ||
		!strings.Contains(w.Body.String(), `"status":"MATCH"`) || f.queries != 2 || f.writes != 0 {
		t.Fatal(w.Code, w.Body.String(), f.queries, f.writes)
	}
}

func TestChainVerificationBindsExpectedDomainAndBlock(t *testing.T) {
	s, f, r, raw := configuredChainFixture(t)
	original := f.proof
	for _, tc := range []struct {
		name   string
		raw    []byte
		proof  audit.ChainEvidence
		err    error
		status string
	}{
		{"original", raw, original, nil, "MATCH"},
		{"tamper", append(append([]byte{}, raw...), ' '), original, nil, "MISMATCH"},
		{"wrong chain", raw, func() audit.ChainEvidence { p := original; p.ChainID = "elsewhere"; return p }(), nil, "DOMAIN_MISMATCH"},
		{"wrong contract", raw, func() audit.ChainEvidence { p := original; p.Contract = "audit_other"; return p }(), nil, "DOMAIN_MISMATCH"},
		{"bad block", raw, func() audit.ChainEvidence { p := original; p.BlockHash = "bad"; return p }(), nil, "UNAVAILABLE"},
		{"transport", raw, original, errors.New("unavailable"), "UNAVAILABLE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.proof, f.proofErr = tc.proof, tc.err
			payload := audit.JSON(map[string]string{"report_id": r.ID, "raw": string(tc.raw), "backend": "chainmaker-sdk"})
			w := postChainFixture(s, context.Background(), "/api/verifications", payload)
			var got chainVerification
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Status != tc.status ||
				(got.Chain != nil) != (tc.status == "MATCH" || tc.status == "MISMATCH") {
				t.Fatal(w.Code, w.Body.String())
			}
		})
	}
}

func TestChainAnchorRequiresMatchingRuleEngineAndProof(t *testing.T) {
	s, f, r, _ := configuredChainFixture(t)
	f.lookupErr = errors.New("NOT_FOUND")
	route := "/api/reports/" + r.ID + "/chain-anchor"
	f.identity.RuleSet.EngineDigest = "wrong-engine"
	w := postChainFixture(s, context.Background(), route, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "CHAIN_RULE_ENGINE_BINDING_MISMATCH") || f.writes != 0 {
		t.Fatal(w.Code, w.Body.String(), f.writes)
	}
	f.identity.RuleSet.EngineDigest = r.EngineDigest
	f.identity.ChainID = "elsewhere"
	w = postChainFixture(s, context.Background(), route, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"UNKNOWN"`) || f.writes != 0 {
		t.Fatal(w.Code, w.Body.String(), f.writes)
	}
	f.identity.ChainID = s.ChainID
	for i := 0; i < 2; i++ {
		w = postChainFixture(s, context.Background(), route, nil)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"CONFIRMED"`) || f.writes != 1 {
			t.Fatal(w.Code, w.Body.String(), f.writes)
		}
	}
	if f.identities != 3 || f.proofs != 2 {
		t.Fatal(f.identities, f.proofs)
	}
}
