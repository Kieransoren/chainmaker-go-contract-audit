package audit

import (
	"byns/audit/registry"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type Ledger interface {
	Query(context.Context, string) (registry.Anchor, error)
	Submit(context.Context, registry.Anchor) (registry.Anchor, error)
	Name() string
}
type ChainEvidence struct {
	ChainID        string `json:"chain_id"`
	Contract       string `json:"contract"`
	TxID           string `json:"tx_id"`
	BlockHeight    uint64 `json:"block_height"`
	BlockHash      string `json:"block_hash"`
	BlockTimestamp int64  `json:"block_timestamp"`
	ConfirmedAt    string `json:"confirmed_at"`
}
type EvidenceLedger interface {
	Evidence(context.Context, string) (ChainEvidence, error)
}
type Receipt struct {
	Backend    string           `json:"backend"`
	Status     string           `json:"status"`
	ReportID   string           `json:"report_id"`
	ReportHash string           `json:"report_hash"`
	Anchor     *registry.Anchor `json:"anchor,omitempty"`
	Error      string           `json:"error,omitempty"`
	Chain      *ChainEvidence   `json:"chain_evidence,omitempty"`
}

func AnchorFrom(r Report, raw []byte) registry.Anchor {
	return registry.Anchor{ReportID: r.ID, ReportHash: Hash(raw), SourceDigest: r.SourceDigest, RulesetID: r.RulesetID, RulesetVersion: r.RulesetVersion, RuleDigest: r.RuleDigest, Schema: r.Schema, AnalysisStatus: r.AnalysisStatus, Parent: r.Parent, Supersedes: r.Supersedes}
}
func Submit(ctx context.Context, s Store, id string, l Ledger) (Receipt, error) {
	r, raw, err := s.Load(id)
	if err != nil {
		return Receipt{}, err
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "PARSE_ERROR" || diagnostic.Code == "MULTIPLE_PACKAGES" {
			return Receipt{}, fmt.Errorf("parse-failed diagnostics are not publishable audit reports")
		}
	}
	source, err := s.Source(id)
	if err != nil || source.Digest != r.SourceDigest {
		return Receipt{}, fmt.Errorf("source snapshot integrity failed")
	}
	receipt := Receipt{Backend: l.Name(), Status: "PENDING", ReportID: id, ReportHash: Hash(raw)}
	d, _ := s.Dir(id)
	path := filepath.Join(d, "anchor_receipt.json")
	if err = AtomicWrite(path, JSON(receipt)); err != nil {
		return receipt, err
	}
	a, queryErr := l.Query(ctx, id)
	if queryErr == nil {
		if a.ReportHash != receipt.ReportHash {
			receipt.Status = "CONFLICT"
			receipt.Error = "existing anchor differs"
		} else {
			receipt.Status = "CONFIRMED"
			receipt.Anchor = &a
		}
	} else {
		// Only an explicit NOT_FOUND allows a new write; unreachable/unknown is never a retry signal.
		if queryErr.Error() != "NOT_FOUND" {
			receipt.Status = "UNKNOWN"
			receipt.Error = "query unavailable; no new submission"
		} else {
			a, err = l.Submit(ctx, AnchorFrom(r, raw))
			if err != nil {
				receipt.Status = "UNKNOWN"
				receipt.Error = err.Error()
			} else if a.ReportHash != receipt.ReportHash {
				receipt.Status = "CONFLICT"
				receipt.Error = "returned anchor hash differs"
			} else {
				receipt.Status = "CONFIRMED"
				receipt.Anchor = &a
			}
		}
	}
	if l.Name() == "mock" && receipt.Status == "CONFIRMED" {
		receipt.Status = "MOCK_CONFIRMED"
	}
	if receipt.Status == "CONFIRMED" {
		if provider, ok := l.(EvidenceLedger); ok {
			evidence, err := provider.Evidence(ctx, receipt.Anchor.TxID)
			if err != nil {
				receipt.Status = "UNKNOWN"
				receipt.Error = "transaction/block evidence unavailable"
			} else {
				receipt.Chain = &evidence
			}
		}
	}
	if err = AtomicWrite(path, JSON(receipt)); err != nil {
		return receipt, err
	}
	return receipt, nil
}

type Verification struct {
	Status     string           `json:"status"`
	Backend    string           `json:"backend"`
	ReportHash string           `json:"report_hash"`
	Source     string           `json:"source"`
	Rules      string           `json:"rules"`
	Anchor     *registry.Anchor `json:"anchor,omitempty"`
	Message    string           `json:"message"`
}

func Verify(ctx context.Context, raw []byte, id string, l Ledger) Verification {
	v := Verification{Backend: l.Name(), ReportHash: Hash(raw), Source: "NOT_PROVIDED", Rules: "NOT_PROVIDED"}
	var r Report
	if err := DecodeReport(raw, &r); err != nil || r.ID != id {
		v.Status = "INVALID"
		v.Message = "invalid report schema/ID/manifest"
		return v
	}
	a, err := l.Query(ctx, id)
	if err != nil {
		v.Status = "UNAVAILABLE"
		if err.Error() == "NOT_FOUND" {
			v.Status = "NOT_FOUND"
		}
		v.Message = "ledger lookup failed"
		return v
	}
	v.Anchor = &a
	if a.ReportHash != v.ReportHash || a.SourceDigest != r.SourceDigest || a.RuleDigest != r.RuleDigest || a.RulesetID != r.RulesetID || a.RulesetVersion != r.RulesetVersion || a.Schema != r.Schema {
		v.Status = "MISMATCH"
		v.Message = "report bytes or associated metadata differ"
		return v
	}
	v.Status = "MATCH"
	if l.Name() == "mock" {
		v.Status = "MOCK_MATCH"
	}
	v.Message = "byte integrity matches; audit accuracy and legal ownership are not established"
	return v
}

// MockLedger persists the contract's actual state machine locally. It is explicitly
// labelled and never represents a real transaction, chain or block.
type MockLedger struct{ Path string }

func (m MockLedger) Name() string { return "mock" }
func (m MockLedger) state() (registry.Memory, error) {
	b, e := os.ReadFile(m.Path)
	if os.IsNotExist(e) {
		return registry.Memory{}, nil
	}
	if e != nil {
		return nil, e
	}
	var kv registry.Memory
	if e = json.Unmarshal(b, &kv); e != nil {
		return nil, e
	}
	if kv == nil {
		return nil, fmt.Errorf("invalid mock state")
	}
	return kv, nil
}
func (m MockLedger) Query(_ context.Context, id string) (registry.Anchor, error) {
	kv, e := m.state()
	if e != nil {
		return registry.Anchor{}, e
	}
	b, e := (registry.Registry{KV: kv}).Handle(registry.Context{}, "getReport", JSON(registry.Request{ID: id}))
	if e != nil {
		return registry.Anchor{}, e
	}
	var a registry.Anchor
	e = json.Unmarshal(b, &a)
	return a, e
}
func (m MockLedger) Submit(_ context.Context, a registry.Anchor) (registry.Anchor, error) {
	if err := os.MkdirAll(filepath.Dir(m.Path), 0700); err != nil {
		return a, err
	}
	lock, err := os.OpenFile(m.Path+".lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return a, fmt.Errorf("mock ledger busy")
	}
	lock.Close()
	defer os.Remove(m.Path + ".lock")
	kv, err := m.state()
	if err != nil {
		return a, err
	}
	reg := registry.Registry{KV: kv}
	subject := Hash([]byte("MOCK-NOT-A-CHAIN-IDENTITY"))
	ctx := registry.Context{Subject: subject, TxID: "mock-" + NewID(), Timestamp: Now()}
	if len(kv) == 0 {
		if _, err = reg.Init(ctx); err != nil {
			return a, err
		}
		if _, err = reg.Handle(ctx, "setPublisher", JSON(registry.Request{Subject: subject, Enabled: true})); err != nil {
			return a, err
		}
	}
	rawRule, ruleErr := reg.Handle(ctx, "getRuleSet", JSON(registry.Request{ID: a.RulesetID, Version: a.RulesetVersion}))
	if ruleErr != nil && ruleErr.Error() == "NOT_FOUND" {
		if _, err = reg.Handle(ctx, "registerRuleSet", JSON(registry.Request{ID: a.RulesetID, Version: a.RulesetVersion, Digest: a.RuleDigest, EngineDigest: Hash([]byte(EngineVersion))})); err != nil {
			return a, err
		}
	} else if ruleErr != nil {
		return a, ruleErr
	} else {
		var rule registry.RuleSet
		if err = json.Unmarshal(rawRule, &rule); err != nil {
			return a, err
		}
		if rule.Digest != a.RuleDigest {
			return a, fmt.Errorf("RULE_DIGEST_MISMATCH")
		}
	}
	b, err := reg.Handle(ctx, "anchorReport", JSON(registry.Request{Anchor: &a}))
	if err != nil {
		return a, err
	}
	if err = AtomicWrite(m.Path, JSON(kv)); err != nil {
		return a, err
	}
	err = json.Unmarshal(b, &a)
	return a, err
}
