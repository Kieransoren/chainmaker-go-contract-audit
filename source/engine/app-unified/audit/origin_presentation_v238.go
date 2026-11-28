package audit

import (
	"encoding/json"
	"fmt"
	"strings"
)

const OriginPresentationVersion238 = "origin-presentation/1.0"

type OriginEvidenceView238 struct {
	Label string `json:"label"`
	Text  string `json:"text"`
}
type OriginView238 struct {
	CheckID        string                  `json:"check_id"`
	Status         string                  `json:"status"`
	Summary        string                  `json:"summary"`
	CommentSummary string                  `json:"comment_summary,omitempty"`
	Limits         string                  `json:"limits,omitempty"`
	Evidence       []OriginEvidenceView238 `json:"evidence,omitempty"`
}
type OriginViews238 struct {
	Version      string          `json:"presentation_version"`
	ReportID     string          `json:"report_id"`
	SourceDigest string          `json:"source_digest"`
	Origins      []OriginView238 `json:"origins"`
}

// This projection is readonly. It does not amend the report, model input or grade.
func OriginPresentations238(r Report) OriginViews238 {
	out := OriginViews238{OriginPresentationVersion238, r.ID, r.SourceDigest, []OriginView238{}}
	if r.Quality != nil {
		for _, c := range r.Quality.BusinessChecks {
			if c.Origin237 != nil {
				out.Origins = append(out.Origins, originView238(r, c))
			}
		}
	}
	return out
}

func originView238(r Report, c BusinessCheck) OriginView238 {
	v := OriginView238{CheckID: c.ID, Status: "UNBOUND_METADATA", Summary: "来源记录无法绑定当前报告，不能作为当前依据。"}
	o := c.Origin237
	if o == nil || !DigestOK(r.SourceDigest) || Hash(JSON(r.Manifest)) != r.SourceDigest || o.Policy != replayOriginPolicy237 ||
		o.SourceDigest != r.SourceDigest || o.CheckID != c.ID || o.PolicyPointer != "/replay_protection/"+c.Function ||
		o.PolicySemantics != "EXPLICIT_REPLAY_POLICY_CHECKER_SEMANTICS_NOT_SOURCE_COMMENT" || c.Evidence == nil ||
		string(JSON(o.Function)) != string(JSON(*c.Evidence)) || len(o.SourceComments) > 64 {
		return v
	}
	files := map[string]File{}
	for _, f := range r.Manifest.Files {
		if !SafeRelative(f.Path) || files[f.Path].Path != "" {
			return v
		}
		files[f.Path] = f
	}
	span := func(e Evidence) bool {
		f, ok := files[e.File]
		return ok && e.Start >= 0 && e.End > e.Start && e.End <= f.Size && len([]byte(e.Quote)) == e.End-e.Start && e.StartLine > 0 && e.EndLine >= e.StartLine
	}
	policy := o.PolicyFile
	file, ok := files[policy.File]
	if !ok || policy.File != "audit-policy.json" || !span(policy) || policy.Start != 0 || policy.End != file.Size ||
		Hash([]byte(policy.Quote)) != file.SHA256 || policy.StartLine != 1 || policy.EndLine != 1+strings.Count(policy.Quote, "\n") ||
		!span(o.Function) || rejectDuplicateKeys([]byte(policy.Quote)) != nil {
		return v
	}
	var p Policy
	if json.Unmarshal([]byte(policy.Quote), &p) != nil || p.Replays[c.Function] != c.Requirement {
		return v
	}
	total := 0
	for _, e := range o.SourceComments {
		total += len(e.Quote)
		if !span(e) || total > 8192 {
			return v
		}
	}
	v.Status = "BOUND_METADATA_REVIEW_REQUIRED"
	v.Summary = "要求来源：显式重放配置及检查器语义；“非空标记”不自动等同于源码注释明文声明。"
	switch o.CommentStatus {
	case "NO_BOUNDED_NONEMPTY_MARKER_CLAUSE_IN_SOURCE_COMMENTS":
		v.CommentSummary = "注释线索：有限词形检查未发现“非空标记”明文条款；同义表述和真实业务要求仍需复核。"
	case "LEXICAL_MENTION_PRESENT_REQUIRES_CONTENT_REVIEW":
		v.CommentSummary = "注释线索：出现相关字样，仍需内容复核；肯定、否定和引用均不自动构成业务批准。"
	default:
		v.CommentSummary = "注释线索状态未知，仍需内容复核。"
	}
	v.Limits = "来源记录对应当前报告；部分源码引用仅核对记录范围，内容和业务授权仍待复核。未执行源码或补丁，未批准完整建议。"
	formatEvidence := func(e Evidence) string {
		return fmt.Sprintf("%s:%d–%d（字节 %d–%d）\n%s", e.File, e.StartLine, e.EndLine, e.Start, e.End, e.Quote)
	}
	v.Evidence = []OriginEvidenceView238{{"显式配置 · " + o.PolicyPointer, formatEvidence(policy)}, {"函数引用", formatEvidence(o.Function)}}
	for i, e := range o.SourceComments {
		v.Evidence = append(v.Evidence, OriginEvidenceView238{fmt.Sprintf("源码注释引用 %d", i+1), formatEvidence(e)})
	}
	return v
}

func writeOriginMarkdownWithEscaper238(b *strings.Builder, r Report, c BusinessCheck, escape func(string) string) {
	md := escape
	if c.Origin237 == nil {
		return
	}
	v := originView238(r, c)
	fmt.Fprintf(b, "\n### 策略与源码来源\n\n展示版本：%s；检查：%s。原 JSON 和内容状态保持。\n\n%s\n\n", OriginPresentationVersion238, md(v.CheckID), v.Summary)
	if v.Status != "BOUND_METADATA_REVIEW_REQUIRED" {
		return
	}
	fmt.Fprintf(b, "%s\n\n%s\n\n", v.CommentSummary, v.Limits)
	for _, e := range v.Evidence {
		fmt.Fprintf(b, "%s\n\n", md(e.Label))
		// Indented code keeps quotes, HTML, links and any backtick/tilde runs inert.
		for _, line := range strings.Split(e.Text, "\n") {
			b.WriteString("    " + line + "\n")
		}
		b.WriteString("\n")
	}
}
