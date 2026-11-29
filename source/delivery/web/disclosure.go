package web

import (
	"errors"
	"net/http"
	"os"
	"sort"
	"strings"

	"byns/audit/audit"
	"byns/audit/registry"
	"byns/delivery/disclosure"
)

var errFindingNotFound = errors.New("FINDING_NOT_FOUND")
var errFindingBinding = errors.New("FINDING_BINDING_INVALID")

// Role tokens are issued for loopback practice, within the workbench session.
func (s *Server) selectLocalDisclosureIdentity(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Role string `json:"role"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256)
	if decode(r, &input) != nil || s.localRoleTokens[input.Role] == "" {
		failure(w, http.StatusBadRequest, "LOCAL_DISCLOSURE_ROLE_INVALID")
		return
	}
	send(w, http.StatusOK, map[string]string{"role": input.Role, "role_token": s.localRoleTokens[input.Role]})
}

func (s *Server) requireLocalRole(w http.ResponseWriter, role, token string) bool {
	if token == "" || s.localRoleTokens[role] != token {
		failure(w, http.StatusForbidden, "LOCAL_DISCLOSURE_ROLE_REQUIRED")
		return false
	}
	return true
}

func (s *Server) localDisclosureWorklist(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Token string `json:"role_token"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256)
	if decode(r, &input) != nil {
		disclosureError(w, disclosure.ErrLocalInvalid)
		return
	}
	role := ""
	for name, token := range s.localRoleTokens {
		if token == input.Token {
			role = name
			break
		}
	}
	if role == "" {
		failure(w, http.StatusForbidden, "LOCAL_DISCLOSURE_ROLE_REQUIRED")
		return
	}
	timelines, err := s.LocalDisclosures.List()
	if err != nil {
		disclosureError(w, err)
		return
	}
	type item struct {
		ID       string `json:"id"`
		State    string `json:"state"`
		Category string `json:"category"`
		Title    string `json:"title"`
		At       string `json:"updated_at"`
	}
	items := make([]item, 0)
	for _, timeline := range timelines {
		if role != disclosure.LocalReporter && role != disclosure.LocalNextRole(timeline.State) &&
			!(role == disclosure.LocalAdmin && timeline.State == registry.Disclosed) {
			continue
		}
		items = append(items, item{timeline.ID, timeline.State, timeline.Category, timeline.Title,
			timeline.Events[len(timeline.Events)-1].At})
	}
	sort.SliceStable(items, func(i, j int) bool {
		return historyReviewTime(items[i].At).After(historyReviewTime(items[j].At))
	})
	send(w, http.StatusOK, items)
}

func (s *Server) disclosureFinding(report audit.Report, id string) (*audit.Finding, string, error) {
	var selected *audit.Finding
	for i := range report.Findings {
		if id != "" && report.Findings[i].ID == id {
			if selected != nil {
				return nil, "", errFindingBinding
			}
			selected = &report.Findings[i]
		}
	}
	if selected == nil {
		return nil, "", errFindingNotFound
	}
	source, err := s.Store.Source(report.ID)
	if err != nil || source.Digest != report.SourceDigest || audit.ValidateEvidence(source, selected.Evidence) != nil {
		return nil, "", errFindingBinding
	}
	// Keep the existing disclosure ID stable for reports opened before local registration existed.
	digest := audit.Hash(audit.JSON(struct {
		ID, Category string
		Evidence     audit.Evidence
	}{selected.ID, selected.Category, selected.Evidence}))
	return selected, digest, nil
}

type localRiskReview struct {
	ReportID string `json:"report_id"`
	audit.Review
}

func (s *Server) localDisclosureReview(w http.ResponseWriter, id string) {
	timeline, err := s.LocalDisclosures.Read(id)
	if err != nil {
		disclosureError(w, err)
		return
	}
	original, raw, err := s.Store.Load(timeline.Report.ReportID)
	if err != nil || audit.Hash(raw) != timeline.Report.ReportHash {
		disclosureError(w, errFindingBinding)
		return
	}
	reports, err := s.Store.List()
	if err != nil {
		failure(w, http.StatusInternalServerError, "STORE_UNAVAILABLE")
		return
	}
	children := make(map[string][]audit.Report)
	for _, report := range reports {
		if report.Supersedes != "" && report.SourceDigest == original.SourceDigest {
			children[report.Supersedes] = append(children[report.Supersedes], report)
		}
	}
	var latest *localRiskReview
	queue := []audit.Report{original}
	seen := make(map[string]bool)
	for i := 0; i < len(queue); i++ {
		report := queue[i]
		if seen[report.ID] {
			continue
		}
		seen[report.ID] = true
		_, digest, err := s.disclosureFinding(report, timeline.FindingID)
		if err != nil || digest != timeline.FindingDigest {
			if report.ID == original.ID {
				disclosureError(w, errFindingBinding)
				return
			}
			continue
		}
		for _, review := range report.Reviews {
			if review.FindingID == timeline.FindingID && (review.Decision == "CONFIRMED" || review.Decision == "DISMISSED") &&
				(latest == nil || historyReviewTime(review.At).After(historyReviewTime(latest.At))) {
				latest = &localRiskReview{ReportID: report.ID, Review: review}
			}
		}
		queue = append(queue, children[report.ID]...)
	}
	send(w, http.StatusOK, struct {
		Review *localRiskReview `json:"review"`
	}{Review: latest})
}

func (s *Server) disclosureCandidate(w http.ResponseWriter, r *http.Request, report audit.Report) {
	selected, digest, err := s.disclosureFinding(report, r.URL.Query().Get("finding_id"))
	if err != nil {
		disclosureError(w, err)
		return
	}
	send(w, http.StatusOK, map[string]string{
		"finding_id": selected.ID, "finding_digest": digest,
		"disclosure_id": registry.DisclosureID(report.ID, digest),
	})
}

func (s *Server) registerLocalDisclosure(w http.ResponseWriter, r *http.Request, report audit.Report, raw []byte) {
	var input struct {
		FindingID string `json:"finding_id"`
		Note      string `json:"note"`
		Token     string `json:"role_token"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if decode(r, &input) != nil {
		disclosureError(w, disclosure.ErrLocalInvalid)
		return
	}
	if !s.requireLocalRole(w, disclosure.LocalReporter, input.Token) {
		return
	}
	selected, digest, err := s.disclosureFinding(report, input.FindingID)
	if err != nil {
		disclosureError(w, err)
		return
	}
	if strings.TrimSpace(input.Note) == "" {
		input.Note = "已在本机登记此风险候选，待核对。"
	}
	timeline, err := s.LocalDisclosures.Register(audit.AnchorFrom(report, raw), *selected, digest, input.Note)
	if err != nil {
		disclosureError(w, err)
		return
	}
	send(w, http.StatusOK, timeline)
}

func (s *Server) advanceLocalDisclosure(w http.ResponseWriter, r *http.Request, id string) {
	var input struct {
		Expected string `json:"expected_state"`
		Note     string `json:"note"`
		Token    string `json:"role_token"`
		FixID    string `json:"fix_report_id"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if decode(r, &input) != nil {
		disclosureError(w, disclosure.ErrLocalInvalid)
		return
	}
	role := disclosure.LocalNextRole(input.Expected)
	if role == "" {
		if input.Expected == registry.Disclosed {
			disclosureError(w, disclosure.ErrLocalDone)
		} else {
			disclosureError(w, disclosure.ErrLocalInvalid)
		}
		return
	}
	if !s.requireLocalRole(w, role, input.Token) {
		return
	}
	var fix *disclosure.LocalFixReport
	if input.Expected == registry.Acknowledged {
		original, err := s.LocalDisclosures.Read(id)
		if err != nil {
			disclosureError(w, err)
			return
		}
		if original.State != input.Expected {
			disclosureError(w, disclosure.ErrLocalStale)
			return
		}
		if input.FixID == "" {
			disclosureError(w, disclosure.ErrLocalFixRequired)
			return
		}
		report, raw, err := s.Store.Load(input.FixID)
		if err != nil || report.Parent != original.Report.ReportID || report.SourceDigest == original.Report.SourceDigest {
			disclosureError(w, disclosure.ErrLocalFixInvalid)
			return
		}
		fix = &disclosure.LocalFixReport{ID: report.ID, Hash: audit.Hash(raw), SourceDigest: report.SourceDigest}
	} else if input.FixID != "" {
		disclosureError(w, disclosure.ErrLocalFixInvalid)
		return
	}
	timeline, err := s.LocalDisclosures.Advance(id, input.Expected, input.Note, fix)
	if err != nil {
		disclosureError(w, err)
		return
	}
	send(w, http.StatusOK, timeline)
}

func disclosureError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errFindingNotFound):
		failure(w, http.StatusNotFound, err.Error())
	case errors.Is(err, os.ErrNotExist):
		failure(w, http.StatusNotFound, "DISCLOSURE_NOT_FOUND")
	case errors.Is(err, disclosure.ErrLocalInvalid), errors.Is(err, disclosure.ErrLocalFixRequired), errors.Is(err, disclosure.ErrLocalFixInvalid):
		failure(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, errFindingBinding), errors.Is(err, disclosure.ErrLocalStale),
		errors.Is(err, disclosure.ErrLocalBusy), errors.Is(err, disclosure.ErrLocalDone):
		failure(w, http.StatusConflict, err.Error())
	default:
		failure(w, http.StatusInternalServerError, "LOCAL_DISCLOSURE_UNAVAILABLE")
	}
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
	if s.LocalDisclosures != nil {
		local, err := s.LocalDisclosures.Read(id)
		if err == nil {
			send(w, http.StatusOK, local)
			return
		}
		if !errors.Is(err, os.ErrNotExist) || s.Disclosures == nil {
			disclosureError(w, err)
			return
		}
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
