package web

import (
	"byns/audit/audit"
	"byns/audit/chainbridge"
	"byns/audit/registry"
	"byns/delivery/verification"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
)

type registryLedger interface {
	audit.Ledger
	EvidenceFor(context.Context, registry.Anchor) (audit.ChainEvidence, error)
	Identity(context.Context, string) (chainbridge.RegistryIdentity, error)
}

var errChainDomain = errors.New("chain or registry contract differs from the configured domain")

// Each HTTP operation holds the shared SDK slot and owns its looked-up record.
// Evidence binds that exact record to the original transaction and block.
type chainOperation struct {
	ledger         registryLedger
	chainID        string
	contract       string
	expected       *registry.Anchor
	engineDigest   string
	record         registry.Anchor
	missingRelated string
}

func (c *chainOperation) Name() string { return c.ledger.Name() }

func reportFields(a registry.Anchor) registry.Anchor {
	a.Publisher, a.TxID, a.Timestamp = "", "", ""
	return a
}

func (c *chainOperation) Query(ctx context.Context, id string) (registry.Anchor, error) {
	record, err := c.ledger.Query(ctx, id)
	if err != nil {
		return record, err
	}
	if record.ReportID != id {
		return registry.Anchor{}, fmt.Errorf("CHAIN_REPORT_ID_MISMATCH")
	}
	if c.expected != nil && record.ReportHash == c.expected.ReportHash && reportFields(record) != *c.expected {
		return registry.Anchor{}, fmt.Errorf("CHAIN_REPORT_METADATA_MISMATCH")
	}
	c.record = record
	return record, nil
}

func (c *chainOperation) Submit(ctx context.Context, a registry.Anchor) (registry.Anchor, error) {
	if c.expected == nil || a != *c.expected {
		return registry.Anchor{}, fmt.Errorf("CHAIN_REPORT_CHANGED")
	}
	for index, related := range []string{a.Parent, a.Supersedes} {
		if related == "" || (index == 1 && related == a.Parent) {
			continue
		}
		linked, err := c.ledger.Query(ctx, related)
		if err != nil {
			if err.Error() == "NOT_FOUND" {
				c.missingRelated = related
				return registry.Anchor{}, errors.New("CHAIN_RELATED_ANCHOR_REQUIRED")
			}
			return registry.Anchor{}, err
		}
		if linked.ReportID != related {
			return registry.Anchor{}, errors.New("CHAIN_REPORT_ID_MISMATCH")
		}
	}
	identity, err := c.ledger.Identity(ctx, a.RulesetVersion)
	if err != nil {
		return registry.Anchor{}, err
	}
	if identity.ChainID != c.chainID || identity.Contract != c.contract {
		return registry.Anchor{}, errChainDomain
	}
	rule := identity.RuleSet
	if !rule.Active || rule.ID != a.RulesetID || rule.Version != a.RulesetVersion ||
		rule.Digest != a.RuleDigest || rule.EngineDigest != c.engineDigest {
		return registry.Anchor{}, fmt.Errorf("CHAIN_RULE_ENGINE_BINDING_MISMATCH")
	}
	record, err := c.ledger.Submit(ctx, a)
	if err != nil {
		return record, err
	}
	if reportFields(record) != a {
		return registry.Anchor{}, fmt.Errorf("CHAIN_REPORT_METADATA_MISMATCH")
	}
	c.record = record
	return record, nil
}

func (c *chainOperation) relatedAnchorError(w http.ResponseWriter) bool {
	if !audit.ValidID(c.missingRelated) {
		return false
	}
	send(w, http.StatusConflict, map[string]string{
		"error": "CHAIN_RELATED_ANCHOR_REQUIRED", "related_report_id": c.missingRelated,
	})
	return true
}

func (c *chainOperation) Evidence(ctx context.Context, txID string) (audit.ChainEvidence, error) {
	if txID == "" || txID != c.record.TxID {
		return audit.ChainEvidence{}, fmt.Errorf("CHAIN_TRANSACTION_UNBOUND")
	}
	proof, err := c.ledger.EvidenceFor(ctx, c.record)
	if err != nil {
		return audit.ChainEvidence{}, err
	}
	if proof.ChainID != c.chainID || proof.Contract != c.contract {
		return audit.ChainEvidence{}, errChainDomain
	}
	hash, err := hex.DecodeString(proof.BlockHash)
	if proof.TxID != txID || err != nil || len(hash) != 32 {
		return audit.ChainEvidence{}, fmt.Errorf("CHAIN_BLOCK_EVIDENCE_INVALID")
	}
	return proof, nil
}

func (s *Server) acquireChain(w http.ResponseWriter) (*chainOperation, bool) {
	if s.RealLedger == nil {
		failure(w, http.StatusForbidden, "REAL_CHAIN_DISABLED")
		return nil, false
	}
	select {
	case s.chainSlot <- struct{}{}:
	default:
		failure(w, http.StatusConflict, "CHAIN_SDK_BUSY")
		return nil, false
	}
	ledger, ok := s.RealLedger.(registryLedger)
	if !ok || s.ChainID == "" || s.ChainContract == "" {
		<-s.chainSlot
		failure(w, http.StatusServiceUnavailable, "CHAIN_BINDING_UNAVAILABLE")
		return nil, false
	}
	return &chainOperation{ledger: ledger, chainID: s.ChainID, contract: s.ChainContract}, true
}

type chainVerification struct {
	verification.Result
	Chain *audit.ChainEvidence `json:"chain_evidence,omitempty"`
}

func (c *chainOperation) verify(ctx context.Context, raw []byte, id string) chainVerification {
	base := audit.Verify(ctx, raw, id, c)
	v := chainVerification{Result: verification.Apply(base, raw, verification.Options{})}
	if v.Anchor == nil {
		return v
	}
	proof, err := c.Evidence(ctx, v.Anchor.TxID)
	if errors.Is(err, errChainDomain) {
		v.Status, v.Message = "DOMAIN_MISMATCH", err.Error()
	} else if err != nil {
		v.Status, v.Message = "UNAVAILABLE", "transaction/block evidence unavailable"
	} else {
		v.Chain = &proof
	}
	v.ReportIntegrity = v.Status
	return v
}

// VerifyBoundReport is the CLI read-only path, with the same domain/block checks as Web.
func VerifyBoundReport(ctx context.Context, ledger audit.Ledger, chainID, contract string, raw []byte, id string, options verification.Options) (chainVerification, error) {
	bound, ok := ledger.(registryLedger)
	if !ok || chainID == "" || contract == "" {
		return chainVerification{}, fmt.Errorf("CHAIN_BINDING_UNAVAILABLE")
	}
	operation := chainOperation{ledger: bound, chainID: chainID, contract: contract}
	result := operation.verify(ctx, raw, id)
	result.Result = verification.Apply(result.Verification, raw, options)
	return result, nil
}
