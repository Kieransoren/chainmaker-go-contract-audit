package web

import (
	"byns/audit/audit"
	"byns/audit/chainbridge"
	"byns/audit/registry"
	"byns/delivery/disclosure"
	"context"
	"net/http"
	"strings"
	"unicode/utf8"
)

type onlineDisclosureChoice struct {
	Role      string `json:"role"`
	Subject   string `json:"subject"`
	Confirmed bool   `json:"confirmed"`
}

func (s *Server) onlineDisclosureContext(w http.ResponseWriter, r *http.Request) (context.Context, func(), bool) {
	if len(s.OnlineSigners) != 3 || s.DisclosureChainID == "" {
		failure(w, http.StatusForbidden, "CHAIN_SIGNING_DISABLED")
		return nil, nil, false
	}
	select {
	case s.chainSlot <- struct{}{}:
	default:
		failure(w, http.StatusServiceUnavailable, "CHAIN_BUSY")
		return nil, nil, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), chainRequestTimeout)
	return ctx, func() { cancel(); <-s.chainSlot }, true
}

func (s *Server) onlineDisclosureIdentity(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 512)
	var input struct {
		Role string `json:"role"`
	}
	if decode(r, &input) != nil {
		failure(w, http.StatusBadRequest, "INVALID_CHAIN_SIGNER")
		return
	}
	ctx, done, ok := s.onlineDisclosureContext(w, r)
	if !ok {
		return
	}
	defer done()
	signer := s.OnlineSigners[input.Role]
	if signer == nil {
		failure(w, http.StatusBadRequest, "INVALID_CHAIN_SIGNER")
		return
	}
	subject, err := signer.Subject(ctx)
	if err != nil || !disclosure.ValidID(subject) {
		failure(w, http.StatusBadGateway, "CHAIN_SIGNER_UNAVAILABLE")
		return
	}
	send(w, http.StatusOK, map[string]string{"role": input.Role, "subject": subject})
}

func (s *Server) requireOnlineSigner(w http.ResponseWriter, ctx context.Context, choice onlineDisclosureChoice, role string) *chainbridge.Bridge {
	if !choice.Confirmed || choice.Role != role || !disclosure.ValidID(choice.Subject) || s.OnlineSigners[role] == nil {
		failure(w, http.StatusForbidden, "CHAIN_SIGNER_ROLE_REQUIRED")
		return nil
	}
	signer := s.OnlineSigners[role]
	subject, err := signer.Subject(ctx)
	if err != nil || subject != choice.Subject {
		failure(w, http.StatusConflict, "CHAIN_SIGNER_CHANGED")
		return nil
	}
	return signer
}

func (s *Server) registerOnlineDisclosure(w http.ResponseWriter, r *http.Request, report audit.Report, raw []byte) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var q struct {
		onlineDisclosureChoice
		FindingID string `json:"finding_id"`
	}
	if decode(r, &q) != nil {
		failure(w, http.StatusBadRequest, "INVALID_DISCLOSURE_PAYLOAD")
		return
	}
	_, digest, err := s.disclosureFinding(report, q.FindingID)
	if err != nil {
		disclosureError(w, err)
		return
	}
	payload, err := disclosure.Registration(s.Store, report.ID, digest)
	if err != nil || payload.ReportDigest != audit.Hash(raw) {
		failure(w, http.StatusConflict, "ACCEPTED_CONTENT_REVIEW_REQUIRED")
		return
	}
	ctx, done, ok := s.onlineDisclosureContext(w, r)
	if !ok {
		return
	}
	defer done()
	signer := s.requireOnlineSigner(w, ctx, q.onlineDisclosureChoice, disclosure.LocalReporter)
	if signer == nil {
		return
	}

	id := registry.DisclosureID(report.ID, digest)
	existing, err := signer.LookupDisclosure(ctx, id)
	if err == nil {
		s.confirmOnlineEvent(w, ctx, signer, existing, id, 0, registry.Registered, q.Subject, payload.ReviewDigest)
		return
	}
	if err.Error() != "NOT_FOUND" {
		onlineDisclosureError(w, err)
		return
	}
	expected := audit.AnchorFrom(report, raw)
	ledger := &chainOperation{ledger: signer, chainID: s.DisclosureChainID, contract: s.DisclosureContract,
		expected: &expected, engineDigest: report.EngineDigest}
	receipt, err := audit.Submit(ctx, s.Store, report.ID, ledger)
	if ledger.relatedAnchorError(w) {
		return
	}
	if err != nil || receipt.Status != "CONFIRMED" {
		failure(w, http.StatusConflict, "CHAIN_REPORT_ANCHOR_REQUIRED")
		return
	}
	record, err := signer.RegisterDisclosure(ctx, id, payload)
	if err != nil {
		onlineDisclosureError(w, err)
		return
	}
	s.confirmOnlineEvent(w, ctx, signer, record, id, 0, registry.Registered, q.Subject, payload.ReviewDigest)
}

func onlineStage(expected string) (state, role string, index int) {
	switch expected {
	case registry.Registered:
		return registry.Acknowledged, disclosure.LocalMaintainer, 1
	case registry.Acknowledged:
		return registry.Fixed, disclosure.LocalMaintainer, 2
	case registry.Fixed:
		return registry.Disclosed, disclosure.LocalAdmin, 3
	default:
		return "", "", 0
	}
}

func (s *Server) advanceOnlineDisclosure(w http.ResponseWriter, r *http.Request, id string) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var q struct {
		onlineDisclosureChoice
		ExpectedState string `json:"expected_state"`
		Note          string `json:"note"`
		FixReportID   string `json:"fix_report_id"`
	}
	if !disclosure.ValidID(id) || decode(r, &q) != nil {
		failure(w, http.StatusBadRequest, "INVALID_DISCLOSURE_PAYLOAD")
		return
	}
	state, role, index := onlineStage(q.ExpectedState)
	note := strings.TrimSpace(q.Note)
	if state == "" || (state == registry.Fixed && (!audit.ValidID(q.FixReportID) || note != "")) ||
		(state != registry.Fixed && (q.FixReportID != "" || note == "" || len(note) > 1024 || !utf8.ValidString(note))) {
		failure(w, http.StatusBadRequest, "INVALID_CHAIN_STAGE_INPUT")
		return
	}
	ctx, done, ok := s.onlineDisclosureContext(w, r)
	if !ok {
		return
	}
	defer done()
	signer := s.requireOnlineSigner(w, ctx, q.onlineDisclosureChoice, role)
	if signer == nil {
		return
	}
	record, err := signer.LookupDisclosure(ctx, id)
	if err != nil {
		onlineDisclosureError(w, err)
		return
	}
	if record.ID != id || len(record.Events) < index || record.Events[index-1].State != q.ExpectedState {
		failure(w, http.StatusConflict, "CHAIN_STAGE_CHANGED")
		return
	}
	if role == disclosure.LocalMaintainer && record.Maintainer != q.Subject {
		failure(w, http.StatusForbidden, "CHAIN_SIGNER_ROLE_REQUIRED")
		return
	}

	payload := registry.DisclosureAdvance{ID: id, State: state, EvidenceDigest: registry.Hash([]byte(note))}
	if state == registry.Fixed {
		fix, raw, err := s.Store.Load(q.FixReportID)
		if err != nil || fix.Parent != record.Report.ReportID || fix.SourceDigest == record.Report.SourceDigest {
			failure(w, http.StatusConflict, "CHAIN_FIX_REPORT_BINDING_MISMATCH")
			return
		}
		anchor, err := signer.Query(ctx, fix.ID)
		if err != nil || reportFields(anchor) != audit.AnchorFrom(fix, raw) {
			failure(w, http.StatusConflict, "CHAIN_FIX_ANCHOR_REQUIRED")
			return
		}
		payload.FixReportID, payload.EvidenceDigest = fix.ID, anchor.ReportHash
	}
	if state == registry.Disclosed {
		payload.PublicBrief = note
	}

	if len(record.Events) == index {
		record, err = signer.AdvanceDisclosure(ctx, payload)
		if err != nil {
			onlineDisclosureError(w, err)
			return
		}
	}
	s.confirmOnlineEvent(w, ctx, signer, record, id, index, state, q.Subject, payload.EvidenceDigest)
}

func (s *Server) confirmOnlineEvent(w http.ResponseWriter, ctx context.Context, signer *chainbridge.Bridge,
	record registry.Disclosure, id string, index int, state, subject, digest string) {
	if record.ID != id || len(record.Events) <= index {
		failure(w, http.StatusBadGateway, "DISCLOSURE_SUBMISSION_UNKNOWN")
		return
	}
	event := record.Events[index]
	if event.State != state || event.Subject != subject || event.EvidenceDigest != digest {
		failure(w, http.StatusConflict, "CHAIN_STAGE_CHANGED")
		return
	}
	proof, err := signer.DisclosureEvidence(ctx, id, event)
	if err != nil || proof.ChainID != s.DisclosureChainID || proof.Contract != s.DisclosureContract ||
		proof.TxID != event.TxID || proof.BlockHeight == 0 || !disclosure.ValidID(proof.BlockHash) {
		failure(w, http.StatusBadGateway, "DISCLOSURE_SUBMISSION_UNKNOWN")
		return
	}
	send(w, http.StatusOK, struct {
		ID    string              `json:"id"`
		State string              `json:"state"`
		Block audit.ChainEvidence `json:"block"`
	}{id, state, proof})
}

func onlineDisclosureError(w http.ResponseWriter, err error) {
	switch err.Error() {
	case "NOT_FOUND":
		failure(w, http.StatusNotFound, "DISCLOSURE_NOT_FOUND")
	case "FORBIDDEN":
		failure(w, http.StatusForbidden, "CHAIN_SIGNER_ROLE_REQUIRED")
	case "CONFLICT", "INVALID_STAGE_ORDER":
		failure(w, http.StatusConflict, "CHAIN_STAGE_CHANGED")
	case "DISCLOSURE_SUBMISSION_UNKNOWN":
		failure(w, http.StatusBadGateway, err.Error())
	default:
		failure(w, http.StatusBadGateway, "CHAIN_DISCLOSURE_UNAVAILABLE")
	}
}
