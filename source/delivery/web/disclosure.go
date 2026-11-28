package web

import (
	"net/http"

	"byns/audit/registry"
	"byns/delivery/disclosure"
)

func (s *Server) disclosurePlan(w http.ResponseWriter, r *http.Request, reportID string) {
	var input struct {
		FindingDigest string `json:"finding_digest"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if decode(r, &input) != nil || !disclosure.ValidID(input.FindingDigest) {
		failure(w, http.StatusBadRequest, "INVALID_FINDING_DIGEST")
		return
	}
	payload, err := disclosure.Registration(s.Store, reportID, input.FindingDigest)
	if err != nil {
		failure(w, http.StatusConflict, "ACCEPTED_CONTENT_REVIEW_REQUIRED")
		return
	}
	send(w, http.StatusOK, struct {
		ID      string                          `json:"disclosure_id"`
		Payload registry.DisclosureRegistration `json:"payload"`
	}{ID: registry.DisclosureID(reportID, payload.FindingDigest), Payload: payload})
}

func (s *Server) disclosureTimeline(w http.ResponseWriter, r *http.Request, id string) {
	if !disclosure.ValidID(id) {
		failure(w, http.StatusBadRequest, "INVALID_DISCLOSURE_ID")
		return
	}
	if s.Disclosures == nil {
		failure(w, http.StatusServiceUnavailable, "DISCLOSURE_LEDGER_NOT_CONFIGURED")
		return
	}
	select {
	case s.chainSlot <- struct{}{}:
		defer func() { <-s.chainSlot }()
	default:
		failure(w, http.StatusServiceUnavailable, "CHAIN_BUSY")
		return
	}
	timeline, err := disclosure.ReadTimeline(r.Context(), s.Disclosures, id, s.DisclosureChainID, s.DisclosureContract)
	if err != nil {
		if err.Error() == "NOT_FOUND" {
			failure(w, http.StatusNotFound, "DISCLOSURE_NOT_FOUND")
		} else {
			failure(w, http.StatusBadGateway, "DISCLOSURE_EVIDENCE_UNAVAILABLE")
		}
		return
	}
	send(w, http.StatusOK, timeline)
}
