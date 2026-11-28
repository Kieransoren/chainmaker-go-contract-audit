package web

import (
	"net/http"

	"byns/audit/audit"
	"byns/audit/registry"
	"byns/delivery/disclosure"
)

func (s *Server) disclosureCandidate(w http.ResponseWriter, r *http.Request, report audit.Report) {
	id := r.URL.Query().Get("finding_id")
	var selected *audit.Finding
	for i := range report.Findings {
		if id != "" && report.Findings[i].ID == id {
			if selected != nil {
				failure(w, http.StatusConflict, "FINDING_BINDING_INVALID")
				return
			}
			selected = &report.Findings[i]
		}
	}
	if selected == nil {
		failure(w, http.StatusNotFound, "FINDING_NOT_FOUND")
		return
	}
	source, err := s.Store.Source(report.ID)
	if err != nil || source.Digest != report.SourceDigest || audit.ValidateEvidence(source, selected.Evidence) != nil {
		failure(w, http.StatusConflict, "FINDING_BINDING_INVALID")
		return
	}
	// Commit to this candidate's verified evidence and category, independent
	// of mutable prose or the reviewer's wording.
	digest := audit.Hash(audit.JSON(struct {
		ID, Category string
		Evidence     audit.Evidence
	}{selected.ID, selected.Category, selected.Evidence}))
	send(w, http.StatusOK, map[string]string{
		"finding_id": selected.ID, "finding_digest": digest,
		"disclosure_id": registry.DisclosureID(report.ID, digest),
	})
}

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
