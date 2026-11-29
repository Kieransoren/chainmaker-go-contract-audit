package presentation

import (
	"byns/audit/audit"
	"byns/delivery/review"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type ReadingData struct {
	Report           audit.Report `json:"report"`
	Original         audit.Report `json:"original_report"`
	RawSHA           string       `json:"raw_report_sha256"`
	ContentReview    review.State `json:"content_review"`
	History          []proseTrace `json:"diagnostic_history"`
	ReadableFindings []string     `json:"readable_finding_ids"`
}

const contentReviewRedaction = "该字段的内容复核结论为需修订或未决；原文及依据保留在诊断历史。"

func setReviewField(doc map[string]interface{}, path, text string) bool {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	var current interface{} = doc
	for i, key := range parts {
		switch v := current.(type) {
		case map[string]interface{}:
			if i == len(parts)-1 {
				if _, ok := v[key].(string); !ok {
					return false
				}
				v[key] = text
				return true
			}
			current = v[key]
		case []interface{}:
			n, e := strconv.Atoi(key)
			if e != nil || n < 0 || n >= len(v) {
				return false
			}
			current = v[n]
		default:
			return false
		}
	}
	return false
}
func reviewedProjection(r audit.Report, state review.State) (audit.Report, []proseTrace) {
	if state.Record == nil {
		return readingProjection(r)
	}
	var history []proseTrace
	var doc map[string]interface{}
	if json.Unmarshal(audit.JSON(r), &doc) != nil {
		return failedProjection(r), append(history, proseTrace{"report", "CONTENT_REVIEW_PROJECTION_FAILED", "无法生成内容复核阅读版"})
	}
	fields := map[string]review.Field{}
	for _, f := range state.Fields {
		fields[f.Path] = f
	}
	for _, a := range state.Record.Fields {
		if a.Decision == "SUPPORTED_WITH_LIMITS" {
			continue
		}
		field, ok := fields[a.Path]
		if !ok || field.TextSHA != a.TextSHA {
			return failedProjection(r), append(history, proseTrace{"report", "CONTENT_REVIEW_BINDING_FAILED", "复核字段无法绑定当前报告"})
		}
		history = append(history, proseTrace{a.Path, "CONTENT_" + a.Decision, map[string]string{"text": field.Text, "notes": a.Notes, "actor": state.Record.Actor, "review_id": state.Record.ReviewID}})
		if !setReviewField(doc, a.Path, contentReviewRedaction) {
			return failedProjection(r), append(history, proseTrace{a.Path, "CONTENT_REVIEW_PROJECTION_FAILED", "字段未能安全隔离"})
		}
	}
	var filtered audit.Report
	if json.Unmarshal(audit.JSON(doc), &filtered) != nil {
		return failedProjection(r), append(history, proseTrace{"report", "CONTENT_REVIEW_PROJECTION_FAILED", "无法安全解码阅读版"})
	}
	projected, machineHistory := readingProjection(filtered)
	return projected, append(machineHistory, history...)
}
func reviewMeta(state review.State) string {
	if state.Record == nil {
		return "逐字段内容复核：尚未登记。当前模型文字仅作待复核草稿，机器门禁通过不代表内容正确。\n\n"
	}
	names := map[string]string{"LIMITED_ACCEPT": "已登记源码限定复核", "REVISE": "内容需修订", "UNRESOLVED": "内容仍有未决项", "NO_REVIEWABLE_CONTENT": "无可复核文字，不能据此认定安全"}
	return fmt.Sprintf("逐字段内容复核：%s；作者：%s；记录：%s；时间：%s。\n\n复核记录只证明本地复核结论与报告、源码和文字摘要匹配；未独立认证，不改变原模型评分、风险确认或补丁验证状态。原报告存证只覆盖原始 JSON，不包含本地复核附件。\n\n", names[state.Status], escaper.Replace(state.Record.Actor), state.Record.ReviewID, escaper.Replace(state.Record.At))
}

var ErrReportHashMismatch = errors.New("REPORT_HASH_MISMATCH")

func Reading(store audit.Store, id string) (ReadingData, error) {
	return ReadingBound(store, id, "")
}

func ReadingBound(store audit.Store, id, expectedSHA string) (ReadingData, error) {
	r, raw, e := store.Load(id)
	if e != nil {
		return ReadingData{}, e
	}
	hash := audit.Hash(raw)
	if expectedSHA != "" && expectedSHA != hash {
		return ReadingData{}, ErrReportHashMismatch
	}
	state, e := review.Inspect(store, id)
	if e != nil {
		return ReadingData{}, e
	}
	if state.ReportSHA != hash {
		return ReadingData{}, fmt.Errorf("CONTENT_REVIEW_REPORT_CHANGED")
	}
	projected, history := reviewedProjection(r, state)
	var readable []string
	for _, f := range projected.Findings {
		for _, value := range []string{f.Reason, f.Preconditions, f.Suggestion} {
			if value != "" && value != pendingProse {
				readable = append(readable, f.ID)
				break
			}
		}
	}
	return ReadingData{Report: projected, Original: r, RawSHA: hash, ContentReview: state,
		History: history, ReadableFindings: readable}, nil
}
