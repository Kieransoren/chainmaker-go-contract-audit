// Package disclosure links reviewed reports to a ledger-backed disclosure timeline.
package disclosure

import (
	"context"
	"errors"
	"regexp"

	"byns/audit/audit"
	"byns/audit/chainbridge"
	"byns/audit/registry"
	"byns/delivery/review"
)

var digest = regexp.MustCompile(`^[a-f0-9]{64}$`)
var reportID = regexp.MustCompile(`^[a-f0-9]{32}$`)

type Reader interface {
	Name() string
	LookupDisclosure(context.Context, string) (registry.Disclosure, error)
	LookupRule(context.Context, string, string) (chainbridge.RegistryIdentity, error)
	DisclosureEvidence(context.Context, string, registry.DisclosureEvent) (audit.ChainEvidence, error)
}

type Event struct {
	registry.DisclosureEvent
	Block          *audit.ChainEvidence `json:"block,omitempty"`
	EvidenceStatus string               `json:"evidence_status"`
}

type Timeline struct {
	Backend       string            `json:"backend"`
	ID            string            `json:"id"`
	State         string            `json:"state"`
	Report        registry.Anchor   `json:"report"`
	Rule          *registry.RuleSet `json:"rule,omitempty"`
	RuleStatus    string            `json:"rule_status"`
	FindingDigest string            `json:"finding_digest"`
	Events        []Event           `json:"events"`
	PublicBrief   string            `json:"public_brief,omitempty"`
}

func ValidID(id string) bool { return digest.MatchString(id) }

// Registration binds the exact review record and report bytes before signing.
func Registration(store audit.Store, id, findingDigest string) (registry.DisclosureRegistration, error) {
	var request registry.DisclosureRegistration
	if !digest.MatchString(findingDigest) {
		return request, errors.New("INVALID_FINDING_DIGEST")
	}
	state, err := review.Inspect(store, id)
	if err != nil {
		return request, err
	}
	if state.Status != "LIMITED_ACCEPT" || !digest.MatchString(state.RecordSHA) {
		return request, errors.New("ACCEPTED_CONTENT_REVIEW_REQUIRED")
	}
	return registry.DisclosureRegistration{ReportID: state.ReportID, ReportDigest: state.ReportSHA,
		FindingDigest: findingDigest, ReviewDigest: state.RecordSHA}, nil
}

func ReadTimeline(ctx context.Context, reader Reader, id, chainID, contract string) (Timeline, error) {
	var result Timeline
	if !ValidID(id) {
		return result, errors.New("INVALID_DISCLOSURE_ID")
	}
	record, err := reader.LookupDisclosure(ctx, id)
	if err != nil {
		return result, err
	}
	states := []string{registry.Registered, registry.Acknowledged, registry.Fixed, registry.Disclosed}
	roles := []string{"reporter", "maintainer", "maintainer", "disclosure_admin"}
	if record.ID != id || !reportID.MatchString(record.Report.ReportID) || !digest.MatchString(record.Report.ReportHash) ||
		!digest.MatchString(record.FindingDigest) || registry.DisclosureID(record.Report.ReportID, record.FindingDigest) != id ||
		len(record.Events) == 0 || len(record.Events) > len(states) {
		return result, errors.New("DISCLOSURE_BINDING_MISMATCH")
	}
	result = Timeline{Backend: reader.Name(), ID: id, State: states[len(record.Events)-1], Report: record.Report,
		FindingDigest: record.FindingDigest, RuleStatus: "UNVERIFIED", Events: make([]Event, 0, len(record.Events))}
	rule, err := reader.LookupRule(ctx, record.Report.RulesetID, record.Report.RulesetVersion)
	if err == nil {
		result.RuleStatus = "MISMATCH"
		if rule.ChainID == chainID && rule.Contract == contract && rule.RuleSet.ID == record.Report.RulesetID &&
			rule.RuleSet.Version == record.Report.RulesetVersion && rule.RuleSet.Digest == record.Report.RuleDigest &&
			digest.MatchString(rule.RuleSet.EngineDigest) {
			result.Rule, result.RuleStatus = &rule.RuleSet, "MATCH"
		}
	}
	for index, event := range record.Events {
		if event.State != states[index] || event.Role != roles[index] || !digest.MatchString(event.Subject) ||
			!digest.MatchString(event.EvidenceDigest) || event.TxID == "" || event.TxTimestamp == "" ||
			(index == 0 && event.Subject != record.Report.Publisher) ||
			((index == 1 || index == 2) && event.Subject != record.Maintainer) ||
			(index == 2 && !reportID.MatchString(event.FixReportID)) {
			return Timeline{}, errors.New("DISCLOSURE_EVENT_MISMATCH")
		}
		status := Event{DisclosureEvent: event, EvidenceStatus: "UNVERIFIED"}
		if chainID != "" && contract != "" {
			proof, err := reader.DisclosureEvidence(ctx, id, event)
			if err == nil && proof.TxID == event.TxID && proof.ChainID == chainID && proof.Contract == contract &&
				proof.BlockHeight > 0 && proof.BlockTimestamp > 0 && digest.MatchString(proof.BlockHash) {
				status.Block, status.EvidenceStatus = &proof, "CONFIRMED"
			}
		}
		result.Events = append(result.Events, status)
	}
	if result.State == registry.Disclosed {
		if record.PublicBrief == "" || registry.Hash([]byte(record.PublicBrief)) != record.Events[3].EvidenceDigest {
			return Timeline{}, errors.New("PUBLIC_BRIEF_DIGEST_MISMATCH")
		}
		result.PublicBrief = record.PublicBrief
	}
	return result, nil
}
