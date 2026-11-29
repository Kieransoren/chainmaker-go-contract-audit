// Package presentation materializes a versioned reading view without changing
// the audit engine's original report, Markdown, source snapshot or model text.
package presentation

import (
	"byns/audit/audit"
	"byns/delivery/review"
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

const RuntimeVariant = "delivery-shell-r04-chain-bound-r02"
const ViewSchema = "delivery-reading-view/5"
const viewFilePrefix = "report-view-v5-"

const pendingProse = "该模型文字未通过当前门禁；原文见末尾诊断历史，不作为当前解释或修复建议。"

type proseTrace struct {
	Path   string      `json:"path"`
	Status string      `json:"status"`
	Value  interface{} `json:"value"`
}

func object(v interface{}) map[string]interface{} { m, _ := v.(map[string]interface{}); return m }
func rows(v interface{}) []interface{}            { a, _ := v.([]interface{}); return a }
func text(v interface{}) string                   { s, _ := v.(string); return s }
func emptyChecks(v interface{}) bool {
	if v == nil {
		return true
	}
	a, ok := v.([]interface{})
	return ok && len(a) == 0
}
func candidateReadable(c map[string]interface{}) bool {
	d := text(c["disposition"])
	o, draft := object(c["original"]), object(c["draft"])
	if text(c["candidate_id"]) == "" || text(o["finding_id"]) == "" || text(o["finding_id"]) != text(draft["finding_id"]) || text(o["category"]) == "" || text(o["category"]) != text(draft["category"]) || !reflect.DeepEqual(o["evidence"], draft["evidence"]) {
		return false
	}
	ev := object(o["evidence"])
	if text(ev["file"]) == "" || text(ev["quote"]) == "" {
		return false
	}
	if !recognizedClaimStatus(text(c["claims_status"]), false) || !recognizedClaimStatus(text(c["transfer_claims_status"]), true) {
		return false
	}
	return (d == "accept" || d == "revise" || d == "withdraw") && emptyChecks(c["checks"])
}
func recognizedClaimStatus(s string, transfer bool) bool {
	if s == "" || s == "NOT_APPLICABLE" {
		return true
	}
	if transfer {
		return s == "VERIFIED_CONDITIONAL_SOURCE_TRANSITION"
	}
	return s == "VERIFIED_WITHIN_SOURCE_SCOPE" || s == "VERIFIED_HOST_WITHDRAWAL_WITNESS"
}
func proposalReadable(family string, c map[string]interface{}) bool {
	p := object(c["model_proposal"])
	if p == nil || text(c["check_id"]) == "" || text(p["check_id"]) != text(c["check_id"]) {
		return false
	}
	status, source, d := text(c["status"]), text(c["source_status"]), text(p["disposition"])
	if family == "business_checks" {
		if status == "CANDIDATE_VIOLATION_REVIEW_REQUIRED" && source == "DECLARED_GUARD_MISSING" && d == "candidate_violation" {
			// This diagnostic is the positive source obligation, not a failed
			// proposal validation. Unknown diagnostic codes still fail closed.
			for _, code := range rows(c["checks"]) {
				if code != "NONEMPTY_MARKER_REQUIREMENT_NOT_ESTABLISHED_AT_PROTECTED_WRITE" {
					return false
				}
			}
			if c["checks"] != nil {
				if _, ok := c["checks"].([]interface{}); !ok {
					return false
				}
			}
			return true
		}
		return status == "SOURCE_CONSISTENT_REVIEW_REQUIRED" && source == "GUARD_AND_MARKER_PRESENT" && d == "source_consistent" && emptyChecks(c["checks"])
	}
	if !emptyChecks(c["checks"]) {
		return false
	}
	if family == "transfer_topic_checks" {
		return status == "CONDITIONAL_EFFECT_REVIEW_REQUIRED" && d == "conditional_effect"
	}
	if family == "source_return_checks" {
		return (status == "SOURCE_RELATION_REVIEW_REQUIRED" && source == "RETURN_MATCH_WITHIN_SCOPE" && d == "source_consistent") ||
			(status == "SOURCE_MISMATCH_REVIEW_REQUIRED" && source == "RETURN_MISMATCH" && d == "source_mismatch")
	}
	// Caller-policy checks currently expose source facts only. A future or
	// malformed model_proposal has no recognized review contract here.
	return false
}

var findingTextFields = [...]string{"reason", "preconditions", "suggestion"}

func sameStaticFinding(f, original map[string]interface{}) bool {
	origin := text(original["origin"])
	evidence := object(original["evidence"])
	return (origin == "RULE" || origin == "POLICY_TOOL") && text(original["finding_id"]) != "" &&
		text(evidence["file"]) != "" && text(evidence["quote"]) != "" && f["model_explanation"] == nil &&
		f["finding_id"] == original["finding_id"] && f["category"] == original["category"] &&
		f["origin"] == original["origin"] && reflect.DeepEqual(f["evidence"], evidence)
}

// In a static audit the unresolved candidate is an engine placeholder with no model text.
func offlineStaticCandidate(c, original map[string]interface{}) bool {
	draft := object(c["draft"])
	if text(c["candidate_id"]) == "" || text(c["disposition"]) != "unresolved" ||
		c["model_proposal"] != nil || c["precondition_binding"] != nil || original["model_explanation"] != nil ||
		text(c["basis"]) != "" || !emptyChecks(c["checks"]) || !sameStaticFinding(draft, original) {
		return false
	}
	for _, field := range findingTextFields {
		if text(draft[field]) != text(original[field]) {
			return false
		}
	}
	return true
}

func offlineStaticTextMatches(f, original map[string]interface{}, corrections []audit.ContentCorrection) bool {
	if !sameStaticFinding(f, original) {
		return false
	}
	for _, field := range findingTextFields {
		expected := text(original[field])
		for _, change := range corrections {
			if change.Target == text(f["finding_id"]) && change.Field == field &&
				(change.Actor == "LOCAL_OPERATOR" || change.Actor == "DEVELOPMENT_ASSISTANT") && change.Before == expected {
				expected = change.After
			}
		}
		value := text(f[field])
		if value != expected && value != contentReviewRedaction {
			return false
		}
	}
	return true
}

// Only the derived reading document is projected. The raw report and all
// rejected text remain unchanged and hash-bound. This policy follows the
// recorded machine statuses; it never grants semantic or patch approval.
func readingProjection(r audit.Report) (audit.Report, []proseTrace) {
	var doc map[string]interface{}
	raw, err := json.Marshal(r)
	if err != nil || json.Unmarshal(raw, &doc) != nil {
		return failedProjection(r), []proseTrace{{Path: "report", Status: "READING_PROJECTION_FAILED", Value: "无法安全生成模型文字阅读版；请核对原始 JSON，当前文字不作解释或建议展示。"}}
	}
	q := object(doc["quality"])
	var history []proseTrace
	blocked, matched := map[string]bool{}, map[string]bool{}
	originals := map[string][]map[string]interface{}{}
	retained := map[string]bool{}
	offlineRules := map[string]bool{}
	currentFindingCounts := map[string]int{}
	for _, raw := range rows(doc["findings"]) {
		currentFindingCounts[text(object(raw)["finding_id"])]++
	}
	type section struct {
		path string
		q    map[string]interface{}
	}
	sections := []section{{"quality", q}}
	packageCandidates := map[string]int{}
	for i, raw := range rows(q["packages"]) {
		pkg := object(raw)
		pkgQuality := object(pkg["quality"])
		sections = append(sections, section{fmt.Sprintf("quality.packages[%d].quality", i), pkgQuality})
		for _, id := range rows(pkg["finding_ids"]) {
			packageCandidates[text(id)] += len(rows(pkgQuality["candidates"]))
		}
	}
	offline := r.Mode == "audit" && r.AIStatus == "OFF" && r.Usage.Requests == 0
	for _, scope := range sections {
		offline = offline && len(rows(scope.q["calls"])) == 0
	}
	for _, scope := range sections {
		q := scope.q
		idCounts, findingCounts := map[string]int{}, map[string]int{}
		for _, raw := range rows(q["candidates"]) {
			c := object(raw)
			idCounts[text(c["candidate_id"])]++
			seen := map[string]bool{}
			for _, key := range []string{"original", "draft"} {
				id := text(object(c[key])["finding_id"])
				if id != "" && !seen[id] {
					findingCounts[id]++
					seen[id] = true
				}
			}
		}
		for i, raw := range rows(q["candidates"]) {
			c := object(raw)
			readable := candidateReadable(c) && idCounts[text(c["candidate_id"])] == 1 && findingCounts[text(object(c["original"])["finding_id"])] == 1 && currentFindingCounts[text(object(c["original"])["finding_id"])] <= 1
			o := object(c["original"])
			id := text(o["finding_id"])
			if id != "" {
				originals[id] = append(originals[id], o)
				retained[id] = retainedSDKRule(c) && idCounts[text(c["candidate_id"])] == 1 &&
					findingCounts[id] == 1 && currentFindingCounts[id] == 1
				offlineRules[id] = offline && offlineStaticCandidate(c, o) && idCounts[text(c["candidate_id"])] == 1 &&
					findingCounts[id] == 1 && currentFindingCounts[id] == 1
			}
			for _, key := range []string{"original", "draft"} {
				id := text(object(c[key])["finding_id"])
				if id != "" {
					matched[id] = true
					blocked[id] = blocked[id] || !readable || text(c["disposition"]) == "withdraw"
				}
			}
			if readable || offlineRules[id] {
				continue
			}
			var originalBinding map[string]interface{}
			if binding := object(c["precondition_binding"]); binding != nil {
				originalBinding = map[string]interface{}{}
				for key, value := range binding {
					originalBinding[key] = value
				}
			}
			history = append(history, proseTrace{fmt.Sprintf("%s.candidates[%d]", scope.path, i), text(c["disposition"]), map[string]interface{}{"basis": c["basis"], "checks": c["checks"], "draft": c["draft"], "model_proposal": c["model_proposal"], "precondition_binding": originalBinding}})
			c["basis"] = pendingProse
			if binding := object(c["precondition_binding"]); binding != nil {
				binding["original_model_preconditions"] = pendingProse
			}
		}
		for _, family := range []string{"business_checks", "transfer_topic_checks", "source_return_checks", "caller_policy_checks"} {
			for i, raw := range rows(q[family]) {
				c := object(raw)
				if c["model_proposal"] == nil || proposalReadable(family, c) {
					continue
				}
				history = append(history, proseTrace{fmt.Sprintf("%s.%s[%d]", scope.path, family, i), text(c["status"]), map[string]interface{}{"checks": c["checks"], "model_proposal": c["model_proposal"]}})
				delete(c, "model_proposal")
				// Gate quotes may repeat rejected prose. Preserve the code/field,
				// while its original quote remains available in the raw JSON.
				for _, claim := range rows(c["business_quality_claims227"]) {
					if w := object(claim); w != nil {
						w["quote"] = pendingProse
					}
				}
			}
		}
	}
	for i, raw := range rows(doc["findings"]) {
		f := object(raw)
		id := text(f["finding_id"])
		// Discovery-stage model explanations are historical text, regardless
		// of whether the later candidate decision was structurally accepted.
		if f["model_explanation"] != nil {
			history = append(history, proseTrace{fmt.Sprintf("findings[%d].model_explanation", i), "DISCOVERY_ORIGINAL_UNREVIEWED", f["model_explanation"]})
			delete(f, "model_explanation")
		}
		origin := text(f["origin"])
		static := origin == "RULE" || origin == "POLICY_TOOL"
		if offlineRules[id] && len(originals[id]) == 1 && offlineStaticTextMatches(f, originals[id][0], r.ContentCorrections) {
			continue
		}
		unboundAI := (!static || len(rows(q["candidates"])) > 0 || packageCandidates[id] > 0) && !matched[id]
		if matched[id] {
			blocked[id] = blocked[id] || len(originals[id]) != 1
			for _, o := range originals[id] {
				if !reflect.DeepEqual(o["evidence"], f["evidence"]) || text(o["category"]) != text(f["category"]) {
					blocked[id] = true
				}
			}
		}
		if !blocked[id] && !unboundAI {
			continue
		}
		history = append(history, proseTrace{fmt.Sprintf("findings[%d]", i), "UNRESOLVED_OR_UNBOUND", map[string]interface{}{"finding_id": id, "reason": f["reason"], "preconditions": f["preconditions"], "suggestion": f["suggestion"], "model_explanation": f["model_explanation"]}})
		if binding := r.Findings[i].SourceRepair; binding != nil && binding.FindingID == id &&
			currentFindingCounts[id] == 1 && len(originals[id]) == 1 && static &&
			reflect.DeepEqual(originals[id][0]["evidence"], f["evidence"]) {
			reason, premise, advice := binding.ReadingText()
			if reason != "" && reason == text(f["reason"]) && advice == text(f["suggestion"]) {
				f["preconditions"] = premise
				delete(f, "model_explanation")
				continue
			}
		}
		if retained[id] && len(originals[id]) == 1 && showRetainedSDKRule(f, originals[id][0]) {
			// Render fixed rule text. The detailed host premise remains in the original report.
			f["preconditions"] = audit.UncheckedSDKScope + " 需核对该状态操作返回非空错误时的后续业务路径。"
		} else {
			for _, key := range findingTextFields {
				f[key] = pendingProse
			}
		}
		delete(f, "model_explanation")
	}
	var projected audit.Report
	if json.Unmarshal(audit.JSON(doc), &projected) != nil {
		return failedProjection(r), []proseTrace{{Path: "report", Status: "READING_PROJECTION_FAILED", Value: "无法安全生成模型文字阅读版；请核对原始 JSON，当前文字不作解释或建议展示。"}}
	}
	return projected, history
}

func failedProjection(r audit.Report) audit.Report {
	// Minimal identity/status record only; never fall back to unfiltered prose.
	return audit.Report{ID: r.ID, Project: "阅读版生成失败", BusinessVersion: r.BusinessVersion, Engine: r.Engine, EngineDigest: r.EngineDigest, DeliveryBuild: r.DeliveryBuild, SourceDigest: r.SourceDigest, RuleDigest: r.RuleDigest, Mode: r.Mode, Gate: "REVIEW_REQUIRED", AIStatus: r.AIStatus, AnalysisStatus: "READING_PROJECTION_FAILED", Diagnostics: []audit.Diagnostic{{Stage: "reading_view", Code: "READING_PROJECTION_FAILED", Message: "请核对原始 JSON；未展示模型解释或建议。"}}}
}

type Record struct {
	ContentReviewID     string `json:"content_review_id,omitempty"`
	ContentReviewSHA    string `json:"content_review_sha256,omitempty"`
	ContentReviewStatus string `json:"content_review_status"`
	Schema              string `json:"schema"`
	Runtime             string `json:"runtime_variant"`
	ReportID            string `json:"report_id"`
	ReportSHA           string `json:"report_sha256"`
	SourceDigest        string `json:"source_digest"`
	EngineDigest        string `json:"engine_source_digest,omitempty"`
	Parent              string `json:"parent_report_id,omitempty"`
	Supersedes          string `json:"supersedes_report_id,omitempty"`
	MarkdownSHA         string `json:"markdown_sha256"`
	Scope               string `json:"scope"`
}
type View struct {
	Markdown     []byte
	Path         string
	ManifestPath string
	Record       Record
}

var escaper = strings.NewReplacer("<", "&lt;", ">", "&gt;", "\r", "", "\n", " ", "[", "\\[", "]", "\\]")

func Render(r audit.Report, rawSHA string) string {
	return renderWithReview(r, rawSHA, review.State{ReportID: r.ID, ReportSHA: rawSHA, SourceDigest: r.SourceDigest, Status: "NOT_REVIEWED", Fields: review.Catalog(r), Scope: review.Scope})
}
func renderWithReview(r audit.Report, rawSHA string, state review.State) string {
	var meta strings.Builder
	fmt.Fprintf(&meta, "阅读版：%s；导出程序：%s\n\n", ViewSchema, RuntimeVariant)
	if rawSHA != "" {
		fmt.Fprintf(&meta, "原始 JSON 摘要：%s\n\n", escaper.Replace(rawSHA))
	}
	if r.Revision > 0 {
		fmt.Fprintf(&meta, "报告修订：%d\n\n", r.Revision)
	}
	if len(r.ContentCorrections) > 0 {
		fmt.Fprintf(&meta, "本地文字修订：%d 处。原模型响应、候选原稿和调用记录保留在原始 JSON；这些编辑不计作新增模型审计或自动通过。\n\n", len(r.ContentCorrections))
		for _, c := range r.ContentCorrections {
			fmt.Fprintf(&meta, "- 文字修订作者：%s；目标：%s / %s；时间：%s。\n", escaper.Replace(c.Actor), escaper.Replace(c.Target), escaper.Replace(c.Field), escaper.Replace(c.At))
		}
		meta.WriteString("\n")
	}
	for _, field := range []struct{ label, value string }{
		{"父报告 ID", r.Parent}, {"替代报告 ID", r.Supersedes},
		{"审计管线", r.Engine}, {"交付标识", r.DeliveryBuild}, {"引擎源码摘要", r.EngineDigest},
	} {
		if field.value != "" {
			fmt.Fprintf(&meta, "%s：%s\n\n", field.label, escaper.Replace(field.value))
		}
	}
	meta.WriteString(reviewMeta(state))
	projected, history := reviewedProjection(r, state)
	if r.Quality != nil && r.AIStatus != "OFF" {
		meta.WriteString("模型文字按原报告记录的门禁状态分开展示，内容仍待复核；阅读版未重新验证来源，修复建议未执行验证。\n\n")
	}
	fmt.Fprintf(&meta, "诊断历史隔离：%d 项。风险候选数量、源码事实和门禁状态保留；原始 JSON 可单独下载。\n\n", len(history))
	body := audit.Markdown(projected)
	if len(history) > 0 {
		body += "\n## 未通过门禁的模型文字 · 诊断历史\n\n以下原文保留用于排查，不作为当前解释或建议；展开查看。\n\n"
		for _, entry := range history {
			body += "<details>\n<summary>" + html.EscapeString(entry.Path+" · "+entry.Status+" · 未通过门禁原文") + "</summary>\n<pre>" + html.EscapeString(string(audit.JSON(entry.Value))) + "</pre>\n</details>\n\n"
		}
	}
	const heading = "# 合约审计报告\n\n"
	if strings.HasPrefix(body, heading) {
		return heading + meta.String() + strings.TrimPrefix(body, heading)
	}
	return meta.String() + body
}

// A successful existing view is immutable. The hard link publishes a complete
// temporary file only if the destination does not already exist. Concurrent
// identical exports converge; conflicting bytes require a new view version.
func sameFile(path string, body []byte) error {
	info, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("READING_VIEW_NOT_REGULAR")
	}
	old, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	if !bytes.Equal(old, body) {
		return fmt.Errorf("READING_VIEW_CONFLICT")
	}
	return nil
}
func writeOnce(path string, body []byte) error {
	if e := sameFile(path, body); e == nil {
		return nil
	} else if !os.IsNotExist(e) {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".view-pending-")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(body)
	}
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	if e = os.Link(name, path); e != nil {
		if os.IsExist(e) {
			return sameFile(path, body)
		}
		return e
	}
	return nil
}
func Ensure(store audit.Store, id string) (View, error) {
	var view View
	r, raw, e := store.Load(id)
	if e != nil {
		return view, e
	}
	dir, e := store.Dir(id)
	if e != nil {
		return view, e
	}
	state, e := review.Inspect(store, id)
	if e != nil {
		return view, e
	}
	if state.ReportSHA != audit.Hash(raw) {
		return view, fmt.Errorf("CONTENT_REVIEW_REPORT_CHANGED")
	}
	view.Markdown = []byte(renderWithReview(r, audit.Hash(raw), state))
	key := "unreviewed"
	if state.Record != nil {
		key = state.Record.ReviewID
	}
	view.Path = filepath.Join(dir, viewFilePrefix+key+".md")
	view.ManifestPath = filepath.Join(dir, viewFilePrefix+key+".json")
	view.Record = Record{Schema: ViewSchema, Runtime: RuntimeVariant, ReportID: r.ID, ReportSHA: audit.Hash(raw), SourceDigest: r.SourceDigest, EngineDigest: r.EngineDigest, Parent: r.Parent, Supersedes: r.Supersedes, MarkdownSHA: audit.Hash(view.Markdown), Scope: "Derived view quarantines rejected/unresolved or unbound model prose in diagnostic history; immutable raw JSON retains all originals. Machine-gate passage is not semantic approval or tested contract repair."}
	view.Record.ContentReviewStatus = state.Status
	if state.Record != nil {
		view.Record.ContentReviewID = state.Record.ReviewID
		view.Record.ContentReviewSHA = state.RecordSHA
	}
	if e = writeOnce(view.Path, view.Markdown); e != nil {
		return View{}, e
	}
	if e = writeOnce(view.ManifestPath, audit.JSON(view.Record)); e != nil {
		return View{}, e
	}
	return view, nil
}
