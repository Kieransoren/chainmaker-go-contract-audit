package web

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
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
		Token    string `json:"role_token"`
		ReportID string `json:"report_id"`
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
	var report *audit.Report
	if input.ReportID != "" {
		selected, _, err := s.Store.Load(input.ReportID)
		if err != nil {
			disclosureError(w, errFindingBinding)
			return
		}
		report = &selected
	}
	timelines, err := s.LocalDisclosures.List()
	if err != nil {
		disclosureError(w, err)
		return
	}
	type item struct {
		ID       string   `json:"id"`
		State    string   `json:"state"`
		Category string   `json:"category"`
		Title    string   `json:"title"`
		ReportID string   `json:"report_id"`
		At       string   `json:"updated_at"`
		Previous []string `json:"previous_ids,omitempty"`
	}
	sort.Slice(timelines, func(i, j int) bool { return preferDisclosure(timelines[i], timelines[j]) })
	groups := make(map[disclosureKey][]disclosure.LocalTimeline)
	for _, timeline := range timelines {
		if report != nil && report.SourceDigest != timeline.Report.SourceDigest {
			continue
		}
		key := s.timelineDisclosureKey(timeline)
		if report != nil {
			_, digest, err := s.disclosureFinding(*report, timeline.FindingID)
			if err != nil || key != s.reportDisclosureKey(*report, timeline.FindingID, digest) {
				continue
			}
		}
		groups[key] = append(groups[key], timeline)
	}
	items := make([]item, 0, len(groups))
	for key, group := range groups {
		timeline := group[0]
		if role != disclosure.LocalReporter && role != disclosure.LocalNextRole(timeline.State) &&
			!(role == disclosure.LocalAdmin && timeline.State == registry.Disclosed) {
			continue
		}
		reportID := key.ReportID
		if key.FindingDigest == "" {
			reportID = timeline.Report.ReportID
		}
		row := item{ID: timeline.ID, State: timeline.State, Category: timeline.Category, Title: timeline.Title,
			ReportID: reportID, At: timeline.Events[len(timeline.Events)-1].At}
		for _, old := range group[1:] {
			row.Previous = append(row.Previous, old.ID)
		}
		items = append(items, row)
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].At == items[j].At {
			return items[i].ID < items[j].ID
		}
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

type disclosureKey struct{ ReportID, FindingDigest string }

// Walk only revisions where the source and the exact finding evidence still match.
func (s *Server) reportDisclosureKey(report audit.Report, findingID, digest string) disclosureKey {
	seen := map[string]bool{report.ID: true}
	for report.Supersedes != "" && !seen[report.Supersedes] {
		parent, _, err := s.Store.Load(report.Supersedes)
		if err != nil || parent.SourceDigest != report.SourceDigest || parent.Revision >= report.Revision {
			break
		}
		if _, parentDigest, err := s.disclosureFinding(parent, findingID); err != nil || parentDigest != digest {
			break
		}
		seen[parent.ID] = true
		report = parent
	}
	return disclosureKey{report.ID, digest}
}

func (s *Server) timelineDisclosureKey(timeline disclosure.LocalTimeline) disclosureKey {
	report, raw, err := s.Store.Load(timeline.Report.ReportID)
	if err == nil && report.SourceDigest == timeline.Report.SourceDigest && audit.Hash(raw) == timeline.Report.ReportHash {
		if _, digest, err := s.disclosureFinding(report, timeline.FindingID); err == nil && digest == timeline.FindingDigest {
			return s.reportDisclosureKey(report, timeline.FindingID, digest)
		}
	}
	return disclosureKey{ReportID: timeline.ID}
}

func preferDisclosure(a, b disclosure.LocalTimeline) bool {
	if len(a.Events) != len(b.Events) {
		return len(a.Events) > len(b.Events)
	}
	aTime, bTime := historyReviewTime(a.Events[0].At), historyReviewTime(b.Events[0].At)
	if !aTime.Equal(bTime) {
		return aTime.Before(bTime)
	}
	return a.ID < b.ID
}

func (s *Server) findLocalDisclosure(report audit.Report, findingID, digest string) (disclosureKey, *disclosure.LocalTimeline, error) {
	key := s.reportDisclosureKey(report, findingID, digest)
	timelines, err := s.LocalDisclosures.List()
	if err != nil {
		return key, nil, err
	}
	var existing *disclosure.LocalTimeline
	for _, timeline := range timelines {
		if timeline.FindingID == findingID && timeline.FindingDigest == digest &&
			timeline.Report.SourceDigest == report.SourceDigest && s.timelineDisclosureKey(timeline) == key &&
			(existing == nil || preferDisclosure(timeline, *existing)) {
			match := timeline
			existing = &match
		}
	}
	return key, existing, nil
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
	if _, digest, err := s.disclosureFinding(original, timeline.FindingID); err != nil || digest != timeline.FindingDigest {
		disclosureError(w, errFindingBinding)
		return
	}
	key := s.reportDisclosureKey(original, timeline.FindingID, timeline.FindingDigest)
	root := original
	if key.ReportID != original.ID {
		root, _, err = s.Store.Load(key.ReportID)
		if err != nil {
			disclosureError(w, errFindingBinding)
			return
		}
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
	queue := []audit.Report{root}
	for i := 0; i < len(queue); i++ {
		report := queue[i]
		_, digest, err := s.disclosureFinding(report, timeline.FindingID)
		if err != nil || digest != timeline.FindingDigest {
			continue
		}
		for _, review := range report.Reviews {
			if review.FindingID == timeline.FindingID && (review.Decision == "CONFIRMED" || review.Decision == "DISMISSED") &&
				(latest == nil || historyReviewTime(review.At).After(historyReviewTime(latest.At))) {
				latest = &localRiskReview{ReportID: report.ID, Review: review}
			}
		}
		for _, child := range children[report.ID] {
			if child.Revision > report.Revision {
				queue = append(queue, child)
			}
		}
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
	disclosureID := registry.DisclosureID(report.ID, digest)
	if s.LocalDisclosures != nil && r.URL.Query().Get("ledger") != "online" {
		key, existing, err := s.findLocalDisclosure(report, selected.ID, digest)
		if err != nil {
			disclosureError(w, err)
			return
		}
		disclosureID = registry.DisclosureID(key.ReportID, digest)
		if existing != nil {
			disclosureID = existing.ID
		}
	}
	send(w, http.StatusOK, map[string]string{
		"finding_id": selected.ID, "finding_digest": digest,
		"disclosure_id": disclosureID,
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
	} else if len(input.Note) > 2000 {
		disclosureError(w, disclosure.ErrLocalInvalid)
		return
	}
	key, existing, err := s.findLocalDisclosure(report, selected.ID, digest)
	if err != nil {
		disclosureError(w, err)
		return
	}
	if existing != nil {
		send(w, http.StatusOK, existing)
		return
	}
	if key.ReportID != report.ID {
		report, raw, err = s.Store.Load(key.ReportID)
		if err != nil {
			disclosureError(w, errFindingBinding)
			return
		}
	}
	timeline, err := s.LocalDisclosures.Register(audit.AnchorFrom(report, raw), *selected, digest, input.Note)
	if err != nil {
		disclosureError(w, err)
		return
	}
	send(w, http.StatusOK, timeline)
}

func (s *Server) localDisclosureRepairExample(w http.ResponseWriter, id string) {
	timeline, err := s.LocalDisclosures.Read(id)
	if err != nil {
		disclosureError(w, err)
		return
	}
	folder := ""
	if timeline.State == registry.Acknowledged {
		folder = s.disclosureRepairExample(timeline.Report, timeline.FindingID, timeline.FindingDigest)
	}
	send(w, http.StatusOK, map[string]string{"folder": folder})
}

func (s *Server) disclosureRepairExample(anchor registry.Anchor, findingID, findingDigest string) string {
	if s.ExamplesDir == "" {
		return ""
	}
	report, raw, err := s.Store.Load(anchor.ReportID)
	if err != nil || audit.Hash(raw) != anchor.ReportHash || report.SourceDigest != anchor.SourceDigest {
		return ""
	}
	for _, finding := range report.Findings {
		if findingID != "" && finding.ID != findingID {
			continue
		}
		var before, after string
		switch finding.Category {
		case "CM-G06":
			before, after = "registry-open", "registry-guarded"
		case "CM-G01", "CM-G05":
			before, after = "risk-mixed-clock-number", "repair-mixed-clock-number"
		case "CM-G02", "CM-G03":
			before, after = "risk-mixed-env-memory", "repair-mixed-env-memory"
		default:
			continue
		}
		source, err := audit.SnapshotDir(filepath.Join(s.ExamplesDir, before))
		if err != nil || source.Digest != report.SourceDigest {
			continue
		}
		if _, digest, err := s.disclosureFinding(report, finding.ID); err == nil && digest == findingDigest {
			target, err := audit.SnapshotDir(filepath.Join(s.ExamplesDir, after))
			if err == nil && target.Digest != source.Digest {
				return after
			}
		}
	}
	return ""
}

func (s *Server) repairParentMatches(timeline disclosure.LocalTimeline, origin disclosureKey, parent audit.Report) bool {
	if origin.FindingDigest == "" || parent.SourceDigest != timeline.Report.SourceDigest {
		return false
	}
	if parent.ID == timeline.Report.ReportID {
		return true
	}
	_, digest, err := s.disclosureFinding(parent, timeline.FindingID)
	return err == nil && digest == origin.FindingDigest &&
		s.reportDisclosureKey(parent, timeline.FindingID, digest) == origin
}

func (s *Server) localDisclosureRepairReports(w http.ResponseWriter, id string) {
	timeline, err := s.LocalDisclosures.Read(id)
	if err != nil {
		disclosureError(w, err)
		return
	}
	reports, err := s.Store.List()
	if err != nil {
		failure(w, http.StatusInternalServerError, "STORE_UNAVAILABLE")
		return
	}
	origin := s.timelineDisclosureKey(timeline)
	byID := make(map[string]audit.Report, len(reports))
	for _, report := range reports {
		byID[report.ID] = report
	}
	type option struct {
		ID      string `json:"report_id"`
		Matches int    `json:"same_category_count"`
	}
	allowed := make(map[string]bool)
	options := make([]option, 0)
	for _, report := range reports {
		if report.Parent == "" || report.SourceDigest == timeline.Report.SourceDigest {
			continue
		}
		matches, checked := allowed[report.Parent]
		if !checked {
			matches = s.repairParentMatches(timeline, origin, byID[report.Parent])
			allowed[report.Parent] = matches
		}
		if !matches {
			continue
		}
		row := option{ID: report.ID}
		for _, finding := range report.Findings {
			if finding.Category == timeline.Category {
				row.Matches++
			}
		}
		options = append(options, row)
	}
	send(w, http.StatusOK, options)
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
		if err != nil || report.SourceDigest == original.Report.SourceDigest {
			disclosureError(w, disclosure.ErrLocalFixInvalid)
			return
		}
		parent, _, err := s.Store.Load(report.Parent)
		if err != nil || !s.repairParentMatches(original, s.timelineDisclosureKey(original), parent) {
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
	mode := r.URL.Query().Get("ledger")
	reader, chainID, contract := s.Disclosures, s.DisclosureChainID, s.DisclosureContract
	switch mode {
	case "":
		// Existing clients keep their original lookup order.
	case "offline":
		if chainID != "" || s.DemoDisclosures != nil {
			reader = s.DemoDisclosures
		}
		chainID, contract = "", ""
	case "online":
		if chainID == "" || reader == nil {
			failure(w, http.StatusServiceUnavailable, "CHAIN_DISCLOSURE_NOT_CONFIGURED")
			return
		}
	default:
		failure(w, http.StatusBadRequest, "INVALID_DISCLOSURE_LEDGER")
		return
	}
	if mode != "online" && s.LocalDisclosures != nil {
		local, err := s.LocalDisclosures.Read(id)
		if err == nil {
			send(w, http.StatusOK, local)
			return
		}
		if !errors.Is(err, os.ErrNotExist) || reader == nil {
			disclosureError(w, err)
			return
		}
	}
	if reader == nil {
		failure(w, http.StatusServiceUnavailable, "DISCLOSURE_LEDGER_NOT_CONFIGURED")
		return
	}
	ctx := r.Context()
	if chainID != "" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, chainRequestTimeout)
		defer cancel()
		select {
		case s.chainSlot <- struct{}{}:
			defer func() { <-s.chainSlot }()
		default:
			failure(w, http.StatusServiceUnavailable, "CHAIN_BUSY")
			return
		}
	}
	timeline, err := disclosure.ReadTimeline(ctx, reader, id, chainID, contract)
	if err != nil {
		if err.Error() == "NOT_FOUND" {
			failure(w, http.StatusNotFound, "DISCLOSURE_NOT_FOUND")
		} else {
			failure(w, http.StatusBadGateway, "DISCLOSURE_EVIDENCE_UNAVAILABLE")
		}
		return
	}
	response := struct {
		disclosure.Timeline
		RepairExample string `json:"repair_example,omitempty"`
	}{Timeline: timeline}
	if chainID != "" && s.OnlineSigners[disclosure.LocalMaintainer] != nil && timeline.State == registry.Acknowledged {
		response.RepairExample = s.disclosureRepairExample(timeline.Report, "", timeline.FindingDigest)
	}
	send(w, http.StatusOK, response)
}
