package audit

import (
	"strings"
	"testing"
)

func repairReportFor(t *testing.T, s Snapshot, category string) Report {
	t.Helper()
	scan := Scan(s)
	for _, f := range scan.Findings {
		if f.Category != category {
			continue
		}
		c := CandidateRecord{ID: "candidate-0001", Original: f, Draft: f, Disposition: "unresolved"}
		if category == "CM-G04" {
			c.Checks = []string{sdkAdviceArgument, sdkAdviceReason}
		}
		return Report{Mode: "audit", EngineDigest: EngineDigest(), RulesetVersion: RuleVersion, SourceDigest: s.Digest,
			Findings: []Finding{f}, Quality: &QualityReport{Candidates: []CandidateRecord{c}, SecurityPaths: scan.SecurityPaths, EffectScopePolicy: EffectScopePolicy}}
	}
	t.Fatal("missing static fixture condition", category)
	return Report{}
}

func TestSourceRepairWriteReturn(t *testing.T) {
	body := `func storeNote(value string)protogo.Response{
cm.Instance.PutState("cal","key",value)
return cm.Success([]byte(value))
}`
	s := decisionFixture(t, body, false, "")
	fresh := func() Report { r := repairReportFor(t, s, "CM-G04"); attachSourceRepairs(s, &r); return r }
	r := fresh()
	f := r.Findings[0]
	if f.SourceRepair == nil || f.SourceRepair.Method != "PutState" || len(f.SourceRepair.Evidence) != 2 ||
		f.SourceRepair.Evidence[1].Quote != "return cm.Success([]byte(value))" || !strings.Contains(f.Suggestion, "成功返回") ||
		!strings.Contains(f.Suggestion, "err.Error()") || validateSourceRepairs(s, r) != nil {
		t.Fatalf("missing source-bound repair: %+v", f)
	}
	if r.Quality.Candidates[0].Original.Suggestion == f.Suggestion {
		t.Fatal("original candidate mutated")
	}
	for _, tc := range []struct {
		name   string
		change func(*Report)
	}{
		{"changed output", func(r *Report) { r.Findings[0].Suggestion = "other" }},
		{"detached success", func(r *Report) { r.Findings[0].SourceRepair.Evidence[1].Start++ }},
		{"removed binding", func(r *Report) { r.Findings[0].SourceRepair = nil }},
		{"rewritten source identity", func(r *Report) { r.Findings[0].SourceRepair.SourceDigest = "unbound" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fresh()
			tc.change(&r)
			if validateSourceRepairs(s, r) == nil {
				t.Fatal("unbound change accepted")
			}
		})
	}
	r = repairReportFor(t, s, "CM-G04")
	r.Quality.Candidates[0].Checks = nil
	attachSourceRepairs(s, &r)
	if r.Findings[0].SourceRepair != nil {
		t.Fatal("ordinary review overwritten")
	}
	legacy := repairReportFor(t, s, "CM-G04")
	legacy.EngineDigest = "archived"
	if validateSourceRepairs(s, legacy) != nil {
		t.Fatal("unmodified old report rejected")
	}
	other := decisionFixture(t, `func storeNote(value string)protogo.Response{
cm.Instance.PutState("cal","key",value)
v,e:=cm.Instance.GetState("other","key")
if e!=nil{return cm.Error(e.Error())}
return cm.Success([]byte(v))
}`, false, "")
	r = repairReportFor(t, other, "CM-G04")
	attachSourceRepairs(other, &r)
	if r.Findings[0].SourceRepair != nil {
		t.Fatal("later checked read was ignored")
	}
}

func TestSourceRepairConditionalWriteback(t *testing.T) {
	_, s := testDetectionSnapshot(t, strings.Replace(detectionFixture, "PLACE_GUARD", "", 1), "", "v2.3.4")
	r := repairReportFor(t, s, "CM-G07")
	attachSourceRepairs(s, &r)
	f := r.Findings[0]
	if f.SourceRepair == nil || len(f.SourceRepair.Evidence) != 3 || !strings.Contains(f.Suggestion, "响应状态") ||
		!strings.Contains(f.Suggestion, "版本校验") || !strings.Contains(f.Suggestion, "鉴权") || validateSourceRepairs(s, r) != nil {
		t.Fatalf("missing conditional advice: %+v", f)
	}
	pre := repairReportFor(t, s, "CM-G07")
	pre.Quality.SecurityPaths[0].ReentryState = &ReentryStateObservation{PreCallWrites: 1}
	attachSourceRepairs(s, &pre)
	if pre.Findings[0].SourceRepair != nil {
		t.Fatal("pre-call-write variant misclassified")
	}
	if repairPutCall(Evidence{Quote: `cm.Instance.DelState("k","v")`}) {
		t.Fatal("deletion classified as writeback")
	}
}
