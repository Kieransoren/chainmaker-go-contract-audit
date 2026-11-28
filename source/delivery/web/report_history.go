package web

import (
	"net/http"
	"sort"
	"time"

	"byns/audit/audit"
	"byns/delivery/review"
)

type reviewLink struct {
	ReportID string `json:"report_id"`
	Status   string `json:"content_status,omitempty"`
	Risks    int    `json:"risk_reviews"`
	Match    string `json:"match"`
}

type historyReport struct {
	ID              string      `json:"report_id"`
	Project         string      `json:"project_name"`
	BusinessVersion string      `json:"business_version"`
	Revision        int         `json:"report_revision"`
	GeneratedAt     string      `json:"generated_at"`
	Findings        int         `json:"finding_count"`
	Parent          string      `json:"parent_report_id,omitempty"`
	SourceDigest    string      `json:"source_digest"`
	Review          *reviewLink `json:"review,omitempty"`
}

func reviewResultKey(r audit.Report) string {
	findings := append([]audit.Finding(nil), r.Findings...)
	for i := range findings {
		findings[i].Review = "" // This is a separate human decision, not a scan result.
	}
	execution := ""
	if r.Quality != nil {
		execution = r.Quality.Execution
	}
	return audit.Hash(audit.JSON(struct {
		Configuration []string
		Findings      []audit.Finding
		Coverage      []audit.RuleCoverage
		Diagnostics   []audit.Diagnostic
		Fields        []review.Field
	}{
		[]string{r.SourceDigest, r.EngineDigest, r.DeliveryBuild, r.RulesetID, r.RuleDigest, r.RulesetVersion,
			r.PromptDigest, r.Mode, r.AIStatus, r.AnalysisStatus, execution, r.Usage.Provider, r.Usage.Model},
		findings, r.Coverage, r.Diagnostics, review.Catalog(r),
	}))
}

func historyReviewTime(s string) time.Time {
	at, _ := time.Parse(time.RFC3339Nano, s)
	return at
}

func (s *Server) reportHistory(w http.ResponseWriter) {
	reports, err := s.Store.List()
	if err != nil {
		failure(w, http.StatusInternalServerError, "STORE_UNAVAILABLE")
		return
	}

	// Advance from older reports to newer ones. Review attachments stay on the
	// original report, and can only be referred to from subsequent scans.
	sort.SliceStable(reports, func(i, j int) bool {
		return historyReviewTime(reports[i].GeneratedAt).Before(historyReviewTime(reports[j].GeneratedAt))
	})
	type groupKey struct{ project, version string }
	type outcomeKey struct {
		groupKey
		result string
	}
	latest := map[groupKey]reviewLink{}
	matches := map[outcomeKey]reviewLink{}
	rows := make([]historyReport, 0, len(reports))
	for _, r := range reports {
		group := groupKey{r.Project, r.BusinessVersion}
		row := historyReport{
			ID: r.ID, Project: r.Project, BusinessVersion: r.BusinessVersion, Revision: r.Revision,
			GeneratedAt: r.GeneratedAt, Findings: len(r.Findings), Parent: r.Parent, SourceDigest: r.SourceDigest,
		}
		status := ""
		state, err := review.Inspect(s.Store, r.ID)
		if err == nil && state.Record != nil && state.Record.Actor == "LOCAL_OPERATOR" {
			status = state.Status
		}
		key := outcomeKey{groupKey: group}
		if status != "" || len(r.Reviews) != 0 || latest[group].ReportID != "" {
			key.result = reviewResultKey(r)
		}
		if status != "" || len(r.Reviews) > 0 {
			link := reviewLink{r.ID, status, len(r.Reviews), "DIRECT"}
			row.Review = &link
			latest[group], matches[key] = link, link
		} else if link, ok := matches[key]; ok {
			link.Match = "SAME_RESULT"
			row.Review = &link
		} else if link, ok := latest[group]; ok {
			link.Match = "HISTORICAL"
			row.Review = &link
		}
		rows = append(rows, row)
	}
	for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
		rows[i], rows[j] = rows[j], rows[i]
	}
	send(w, http.StatusOK, rows)
}
