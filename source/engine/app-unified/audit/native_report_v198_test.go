package audit

import (
	"strings"
	"testing"
)

func reportFixture198(t *testing.T) (Snapshot, CandidateRecord, Finding) {
	t.Helper()
	s := stageFixture196(t)
	a := SourceNativeStages196(s)
	s.nativeStages196 = &a
	f := Finding{Category: "CM-G05", Evidence: a.Traces[0].Stages[0].Evidence, Reason: "实际转移金额一概为A0+1。", Preconditions: "receiver处于上界等值时都会回绕。", Suggestion: "删除amount++；保留原守卫与两次写入错误检查。"}
	c := CandidateRecord{ID: "one", Original: f, Draft: f, Disposition: "accept", Basis: "旧模型依据仍需修订：receiver每次都会回绕。", Checks: []string{}}
	return s, c, f
}

func TestV198NativeReportFactsKeepRawModelSeparateAndUnapproved(t *testing.T) {
	s, c, f := reportFixture198(t)
	before := string(JSON(c))
	binding := nativeReportBinding198(s, c, f)
	if binding == nil {
		t.Fatal("missing source-bound rendered view")
	}
	trace := s.nativeStages196.Traces[0]
	if binding.Actor != "HOST_SOURCE_VERIFIER" || binding.Policy != NativeReportPolicy198 || binding.SourceDigest != s.Digest || binding.TraceID != trace.ID || binding.TraceSHA != Hash(JSON(trace)) || binding.CasesSHA != Hash(JSON(trace.Cases)) || binding.SDKInterfaceSHA != sdkReference(s).InterfaceSHA {
		t.Fatal("missing proof provenance", binding)
	}
	if binding.ModelText.Reason != f.Reason || binding.ModelText.Preconditions != f.Preconditions || binding.ModelText.Basis != c.Basis || binding.ModelText.Suggestion != f.Suggestion || string(JSON(c)) != before {
		t.Fatal("raw model/source candidate silently rewritten")
	}
	if binding.ModelTextStatus != "UNREVIEWED_NOT_APPROVED_BY_HOST_FACTS" {
		t.Fatal("host facts approved original prose")
	}
	for _, part := range []string{"程序", "wrap_w(A0+1)", "wrap_w(S0-A1)", "wrap_w(R0+A1)", "2147483647", "-2147483648", "9223372036854775807", "-9223372036854775808", "receiver加法不回绕"} {
		if !strings.Contains(binding.Reason, part) {
			t.Fatal("missing exact source arithmetic separation", part, binding.Reason)
		}
	}
	if !strings.Contains(binding.Preconditions, "全部") || !strings.Contains(binding.Preconditions, "SDK") || !strings.Contains(binding.Preconditions, "写入候选") || !strings.Contains(binding.Scope, "不证明") {
		t.Fatal("missing complete conditional/source-only scope", binding)
	}
}

func TestV198NativeReportRefusesUnboundOrUnsupportedViews(t *testing.T) {
	for _, kind := range []string{"wrong_category", "withdraw", "unresolved", "host_check", "foreign_evidence", "outside_arithmetic", "missing_analysis", "source_drift", "trace_tamper", "case_tamper", "ambiguous_trace", "unsupported_analysis"} {
		t.Run(kind, func(t *testing.T) {
			s, c, f := reportFixture198(t)
			switch kind {
			case "wrong_category":
				f.Category = "CM-G04"
			case "withdraw":
				c.Disposition = "withdraw"
			case "unresolved":
				c.Disposition = "unresolved"
			case "host_check":
				c.Checks = []string{"MODEL_TEXT_UNRESOLVED"}
			case "foreign_evidence":
				f.Evidence.Quote = "not source"
			case "outside_arithmetic":
				f.Evidence = s.nativeStages196.Traces[0].SDKCalls[0]
			case "missing_analysis":
				s.nativeStages196 = nil
			case "source_drift":
				s.nativeStages196.SourceDigest = strings.Repeat("0", 64)
			case "trace_tamper":
				s.nativeStages196.Traces[0].ID = "ns_foreign"
			case "case_tamper":
				s.nativeStages196.Traces[0].Cases[2].Steps[2].Wrap = true
			case "ambiguous_trace":
				s.nativeStages196.Traces = append(s.nativeStages196.Traces, s.nativeStages196.Traces[0])
			case "unsupported_analysis":
				s.nativeStages196.Status = "UNSUPPORTED_BUDGET"
			}
			if nativeReportBinding198(s, c, f) != nil {
				t.Fatal("unverified native report view rendered", kind)
			}
		})
	}
}
