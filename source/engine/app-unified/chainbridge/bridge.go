// Package chainbridge keeps the legacy SDK in a separate, trusted local process.
package chainbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"byns/audit/audit"
	"byns/audit/registry"
)

type Bridge struct{ binary, config, contract string }

type RegistryIdentity struct {
	ChainID  string           `json:"chain_id"`
	Contract string           `json:"contract"`
	RuleSet  registry.RuleSet `json:"ruleset"`
}

func New(binary, config, contract string) (*Bridge, error) {
	if !strings.HasPrefix(contract, "audit_") || len(contract) > 32 || strings.ContainsAny(contract, "/\\ \t\n") {
		return nil, fmt.Errorf("dedicated audit_ contract required")
	}
	for _, p := range []string{binary, config} {
		info, e := os.Stat(p)
		if !filepath.IsAbs(p) || e != nil || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("absolute trusted bridge/config file required")
		}
	}
	return &Bridge{binary: binary, config: config, contract: contract}, nil
}
func (*Bridge) Name() string { return "chainmaker-sdk" }
func (b *Bridge) call(ctx context.Context, command, id string, input, output interface{}) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	args := []string{"--allow-chain-rpc", "--config", b.config, "--contract", b.contract, "--command", command, "--id", id}
	cmd := exec.CommandContext(ctx, b.binary, args...)
	if input != nil {
		cmd.Stdin = bytes.NewReader(audit.JSON(input))
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		switch message := strings.TrimSpace(stderr.String()); message {
		case "NOT_FOUND", "FORBIDDEN", "CONFLICT", "INVALID_STAGE_ORDER", "DISCLOSURE_SUBMISSION_UNKNOWN":
			return fmt.Errorf("%s", message)
		}
		return fmt.Errorf("CHAIN_BRIDGE_UNAVAILABLE_OR_REJECTED")
	}
	if stdout.Len() > 32768 {
		return fmt.Errorf("CHAIN_BRIDGE_OUTPUT_LIMIT")
	}
	return json.Unmarshal(stdout.Bytes(), output)
}
func (b *Bridge) Query(ctx context.Context, id string) (registry.Anchor, error) {
	var a registry.Anchor
	e := b.call(ctx, "query", id, nil, &a)
	return a, e
}
func (b *Bridge) Submit(ctx context.Context, a registry.Anchor) (registry.Anchor, error) {
	var saved registry.Anchor
	e := b.call(ctx, "submit-record", "", registry.Request{Anchor: &a}, &saved)
	return saved, e
}
func (b *Bridge) Evidence(ctx context.Context, id string) (audit.ChainEvidence, error) {
	var evidence audit.ChainEvidence
	e := b.call(ctx, "evidence", id, nil, &evidence)
	return evidence, e
}

func (b *Bridge) EvidenceFor(ctx context.Context, anchor registry.Anchor) (audit.ChainEvidence, error) {
	var evidence audit.ChainEvidence
	e := b.call(ctx, "evidence-record", anchor.TxID, registry.Request{Anchor: &anchor}, &evidence)
	return evidence, e
}

func (b *Bridge) Identity(ctx context.Context, rulesetVersion string) (RegistryIdentity, error) {
	var identity RegistryIdentity
	e := b.call(ctx, "identity", rulesetVersion, nil, &identity)
	return identity, e
}

func (b *Bridge) LookupDisclosure(ctx context.Context, id string) (registry.Disclosure, error) {
	var record registry.Disclosure
	err := b.call(ctx, "disclosure-query", id, nil, &record)
	return record, err
}

func (b *Bridge) LookupRule(ctx context.Context, id, version string) (RegistryIdentity, error) {
	var identity RegistryIdentity
	err := b.call(ctx, "disclosure-rule", "", registry.Request{ID: id, Version: version}, &identity)
	return identity, err
}

func (b *Bridge) DisclosureEvidence(ctx context.Context, id string, event registry.DisclosureEvent) (audit.ChainEvidence, error) {
	var evidence audit.ChainEvidence
	input := struct {
		ID    string                   `json:"id"`
		Event registry.DisclosureEvent `json:"event"`
	}{ID: id, Event: event}
	err := b.call(ctx, "disclosure-evidence", event.TxID, input, &evidence)
	return evidence, err
}

func (b *Bridge) Subject(ctx context.Context) (string, error) {
	var result struct {
		Subject string `json:"subject"`
	}
	err := b.call(ctx, "whoami", "", nil, &result)
	return result.Subject, err
}

func (b *Bridge) RegisterDisclosure(ctx context.Context, id string, request registry.DisclosureRegistration) (registry.Disclosure, error) {
	var record registry.Disclosure
	err := b.call(ctx, "disclosure-register", id, request, &record)
	return record, err
}

func (b *Bridge) AdvanceDisclosure(ctx context.Context, request registry.DisclosureAdvance) (registry.Disclosure, error) {
	var record registry.Disclosure
	err := b.call(ctx, "disclosure-advance", request.ID, request, &record)
	return record, err
}
