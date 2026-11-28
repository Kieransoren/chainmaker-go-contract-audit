// Package review binds attributed local content assessments to immutable reports.
// It records review scope, never model accuracy, independent attestation or a
// tested repair. It does not modify or approve the audit engine's raw report.
package review

import (
	"byns/audit/audit"
	"encoding/json"
	"fmt"
	"sort"
)

const Version = "report-content-review/1.0"
const CatalogVersion = "current-report-text/1.0"
const Limit = 1024 * 1024
const MaxRecords = 128
const Scope = "SOURCE_AND_TEXT_HASH_BOUND_LOCAL_REVIEW; no independent attestation, new model inference, risk confirmation or tested patch approval"

type Field struct {
	Path    string `json:"path"`
	TextSHA string `json:"text_sha256"`
	Text    string `json:"text"`
	Label   string `json:"label"`
}
type Assessment struct {
	Path     string `json:"path"`
	TextSHA  string `json:"text_sha256"`
	Decision string `json:"decision"`
	Notes    string `json:"notes"`
}
type Request struct {
	Version        string       `json:"version"`
	CatalogVersion string       `json:"catalog_version"`
	ReportID       string       `json:"report_id"`
	ReportSHA      string       `json:"report_sha256"`
	SourceDigest   string       `json:"source_digest"`
	BaseReviewID   string       `json:"base_review_id,omitempty"`
	Actor          string       `json:"actor"`
	Notes          string       `json:"notes"`
	Fields         []Assessment `json:"fields"`
}
type Record struct {
	Request
	ReviewID    string `json:"review_id"`
	Sequence    int    `json:"sequence"`
	PreviousSHA string `json:"previous_review_sha256,omitempty"`
	At          string `json:"at"`
	Status      string `json:"status"`
	Scope       string `json:"scope"`
}
type State struct {
	ReportID     string  `json:"report_id"`
	ReportSHA    string  `json:"report_sha256"`
	SourceDigest string  `json:"source_digest"`
	Status       string  `json:"status"`
	RecordSHA    string  `json:"record_sha256,omitempty"`
	Record       *Record `json:"record,omitempty"`
	Fields       []Field `json:"fields"`
	Scope        string  `json:"scope"`
}

// Draft/original candidates and discovery explanations are historical, not the
// current displayed text. The legacy benchmark's broader field set stays intact.
func Catalog(r audit.Report) []Field {
	out := []Field{}
	add := func(path, label, text string) {
		if text != "" {
			out = append(out, Field{path, audit.Hash([]byte(text)), text, label})
		}
	}
	for i, f := range r.Findings {
		base := fmt.Sprintf("/findings/%d/", i)
		label := fmt.Sprintf("%s 候选%d", f.Category, i+1)
		add(base+"observed_fact", label+" · 原始事实", f.Fact)
		add(base+"reason", label+" · 原因", f.Reason)
		add(base+"preconditions", label+" · 成立前提", f.Preconditions)
		add(base+"suggestion", label+" · 建议", f.Suggestion)
	}
	if q := r.Quality; q != nil {
		for i, c := range q.Candidates {
			add(fmt.Sprintf("/quality/candidates/%d/basis", i), c.Original.Category+" · 复核依据", c.Basis)
		}
		// Marshal the already typed report to inspect only this explicit set of
		// current presentation families. Paths can never address arbitrary files.
		var doc map[string]interface{}
		if e := json.Unmarshal(audit.JSON(r), &doc); e != nil {
			panic("typed report JSON cannot be decoded")
		}
		quality, _ := doc["quality"].(map[string]interface{})
		for _, family := range []string{"business_checks", "caller_policy_checks", "transfer_topic_checks", "source_return_checks"} {
			rows, _ := quality[family].([]interface{})
			for i, v := range rows {
				row, _ := v.(map[string]interface{})
				base := fmt.Sprintf("/quality/%s/%d", family, i)
				if s, _ := row["scope"].(string); s != "" {
					add(base+"/scope", "专项范围说明", s)
				}
				proposal, _ := row["model_proposal"].(map[string]interface{})
				binding, _ := row["host_replay_preconditions"].(map[string]interface{})
				rendered, _ := binding["rendered"].(string)
				for _, key := range []string{"basis", "preconditions", "suggestion"} {
					if family == "business_checks" && key == "preconditions" && rendered != "" {
						add(base+"/host_replay_preconditions/rendered", "程序核对的成立前提", rendered)
						continue
					}
					if s, _ := proposal[key].(string); s != "" {
						add(base+"/model_proposal/"+key, "专项模型文字 · "+key, s)
					}
				}
			}
		}
		for i, s := range q.AuditScope {
			add(fmt.Sprintf("/quality/audit_scope/%d/note", i), "审计范围说明", s.Note)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
