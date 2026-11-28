package audit

import (
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"
)

func originReport238(t testing.TB) Report {
	t.Helper()
	raw, e := os.ReadFile("testdata/v238/origin-report.json")
	if e != nil || Hash(raw) != "cb993fc27b4a7124462709dd4027db21c065b4968f5318597982e09bcd03f782" {
		t.Fatal("actual237 report pin", e)
	}
	var r Report
	if json.Unmarshal(raw, &r) != nil {
		t.Fatal("report JSON")
	}
	return r
}
func TestV238SharedOriginProjectionAndOldMarkdownBytes(t *testing.T) {
	r := originReport238(t)
	before := string(JSON(r))
	views := OriginPresentations238(r)
	if views.ReportID != r.ID || views.SourceDigest != r.SourceDigest || len(views.Origins) != 1 || views.Origins[0].Status != "BOUND_METADATA_REVIEW_REQUIRED" || len(views.Origins[0].Evidence) < 3 {
		t.Fatal("bound shared origin missing", string(JSON(views)))
	}
	legacy, e := os.ReadFile("testdata/v238/origin-report.md")
	if e != nil || Hash(legacy) != "734454d19ab08cd1c232326046fa5a898622e25df9f42b9092e8074943dd750d" || markdownWithOrigins238(r, false) != string(legacy) {
		t.Fatal("original237 export changed", e)
	}
	updated := Markdown(r)
	for _, v := range []string{"策略与源码来源", views.Origins[0].Summary, views.Origins[0].CommentSummary, views.Origins[0].Limits, "/replay_protection/claimNote", "at most once", "NOT_TESTED", "UNREVIEWED"} {
		if !strings.Contains(updated, v) {
			t.Fatal("projection/export mismatch", v)
		}
	}
	if string(JSON(r)) != before || r.Gate != "REVIEW_REQUIRED" || r.Quality.FixVerification != "NOT_TESTED" || r.Quality.SourceExecuted {
		t.Fatal("rendering changed immutable report or approval")
	}
}
func TestV238UnboundOriginNeverRenderedAsBound(t *testing.T) {
	for _, mode := range []string{"source_digest", "manifest", "check_id", "function", "policy_pointer", "namespace", "policy_quote", "function_quote", "comment_span", "oversized", "unknown_policy"} {
		t.Run(mode, func(t *testing.T) {
			r := originReport238(t)
			c := &r.Quality.BusinessChecks[0]
			o := c.Origin237
			switch mode {
			case "source_digest":
				o.SourceDigest = Hash([]byte("other"))
			case "manifest":
				r.Manifest.Files[0].SHA256 = Hash([]byte("other"))
			case "check_id":
				o.CheckID = "foreign"
			case "function":
				o.Function.File = "foreign.go"
			case "policy_pointer":
				o.PolicyPointer = "/replay_protection/foreign"
			case "namespace":
				c.Requirement.Namespace = "foreign"
			case "policy_quote":
				o.PolicyFile.Quote = strings.Replace(o.PolicyFile.Quote, "issued_note", "foreign_key", 1)
			case "function_quote":
				o.Function.Quote = "forged"
			case "comment_span":
				o.SourceComments[0].End++
			case "oversized":
				for len(o.SourceComments) < 65 {
					o.SourceComments = append(o.SourceComments, o.SourceComments[0])
				}
			case "unknown_policy":
				o.Policy = "unknown/999"
			}
			v := OriginPresentations238(r).Origins[0]
			md := Markdown(r)
			if v.Status != "UNBOUND_METADATA" || len(v.Evidence) != 0 || !strings.Contains(md, v.Summary) || strings.Contains(md, "源码注释引用 1") {
				t.Fatal("unbound origin or quotes presented as bound", string(JSON(v)))
			}
		})
	}
}
func TestV238UnknownAndMentionStatusRemainReviewRequired(t *testing.T) {
	for _, status := range []string{"LEXICAL_MENTION_PRESENT_REQUIRES_CONTENT_REVIEW", "unknown"} {
		r := originReport238(t)
		r.Quality.BusinessChecks[0].Origin237.CommentStatus = status
		v := OriginPresentations238(r).Origins[0]
		if v.Status != "BOUND_METADATA_REVIEW_REQUIRED" || !strings.Contains(v.CommentSummary, "复核") || strings.Contains(v.CommentSummary, "未发现") {
			t.Fatal("unknown became absence or approval", string(JSON(v)))
		}
	}
	r := originReport238(t)
	r.Quality.BusinessChecks[0].Origin237 = nil
	if len(OriginPresentations238(r).Origins) != 0 || strings.Contains(Markdown(r), "策略与源码来源") {
		t.Fatal("historical report acquired synthetic provenance")
	}
}
func TestV238OriginQuotesStayIndentedInMarkdown(t *testing.T) {
	r := originReport238(t)
	c := &r.Quality.BusinessChecks[0]
	payload := "// ```\n<img src=x onerror=window.originInjected=1>\n~~~\n![remote](https://example.invalid/private)\n"
	c.Origin237.SourceComments[0].Quote = payload
	c.Origin237.SourceComments[0].End = c.Origin237.SourceComments[0].Start + len(payload)
	// Span is structurally within the source manifest. It is a quote record, not reverified source contents.
	if c.Origin237.SourceComments[0].End > r.Manifest.Files[1].Size {
		t.Fatal("test quote must fit existing source file")
	}
	view := OriginPresentations238(r).Origins[0]
	if view.Status != "BOUND_METADATA_REVIEW_REQUIRED" {
		t.Fatal("test projection unavailable")
	}
	md := Markdown(r)
	for _, line := range strings.Split(strings.TrimSuffix(payload, "\n"), "\n") {
		if !strings.Contains(md, "    "+line+"\n") {
			t.Fatal("quote escaped indented code", line)
		}
	}
	if strings.Contains(md, "\n<img") || strings.Contains(md, "\n![remote]") || strings.Contains(md, "\n~~~") {
		t.Fatal("active Markdown/source markup escaped code block")
	}
}
func legacyMarkdownEscape238(s string) string {
	return strings.NewReplacer("<", "&lt;", ">", "&gt;", "\r", "", "\n", " ", "[", "\\[", "]", "\\]").Replace(s)
}

func TestV238SharedEscapeExactBytesAndFourConcurrent(t *testing.T) {
	cases := []string{"", "ordinary", "<script>\r\n[link]", "中文é中\n[one][two]", string([]byte{'a', 0, 0xff, '<', '[', ']'})}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 24; j++ {
				for _, s := range cases {
					if md(s) != legacyMarkdownEscape238(s) {
						t.Error("shared escape bytes differ")
					}
				}
			}
		}()
	}
	wg.Wait()
	for _, mode := range []string{"actual", "unknown_status", "unbound", "no_quality", "untrusted_labels"} {
		t.Run(mode, func(t *testing.T) {
			r := originReport238(t)
			switch mode {
			case "unknown_status":
				r.Quality.BusinessChecks[0].Origin237.CommentStatus = "unknown"
			case "unbound":
				r.Quality.BusinessChecks[0].Origin237.CheckID = "foreign"
			case "no_quality":
				r.Quality = nil
			case "untrusted_labels":
				r.Project = "<img>\r\n[link]"
				r.Quality.BusinessChecks[0].Proposal = &BusinessDecision{Basis: "<script>\n[foo]", Preconditions: "[condition]", Suggestion: "[keep] <error>"}
			}
			for _, origins := range []bool{false, true} {
				old := markdownWithOriginEscaper238(r, origins, legacyMarkdownEscape238)
				current := markdownWithOrigins238(r, origins)
				if old != current {
					t.Fatal("optimized export changed actual output bytes", mode, origins)
				}
			}
		})
	}
}

func BenchmarkV238MarkdownOriginAblation(b *testing.B) {
	r := originReport238(b)
	for _, arm := range []string{"legacy237", "unoptimized238", "current238"} {
		name := arm
		enabled := arm != "legacy237"
		escape := legacyMarkdownEscape238
		if arm == "current238" {
			escape = md
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			last := ""
			for i := 0; i < b.N; i++ {
				last = markdownWithOriginEscaper238(r, enabled, escape)
			}
			if strings.Contains(last, "策略与源码来源") != enabled {
				b.Fatal("wrong presentation ablation")
			}
		})
	}
}
