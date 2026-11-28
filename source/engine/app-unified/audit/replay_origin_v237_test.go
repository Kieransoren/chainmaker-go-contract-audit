package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const correctedOriginBasis237 = "源码声明每个ticket至多成功一次，首次可接受空body。非空标记来自显式重放检查策略及现有seen非空判重实现的必要条件，并非源码注释中的独立非空条款。当前body为空的受限源码路径会写入空标记；SDK成功与后续读回为空仍是假设，未证明链提交、回滚或完整外部可达。"

func originRow237(t testing.TB) capturedBusiness227 {
	t.Helper()
	raw, e := os.ReadFile("testdata/v237/actual233-marker-attribution.json")
	if e != nil || Hash(raw) != "f868ff7a74c8e7fd23a10c9c602bc294a4eb9bcc5fd35436fbca46d48fa2267c" {
		t.Fatal("unchanged actual233 fixture", e)
	}
	var rows []capturedBusiness227
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 1 {
		t.Fatal("one actual source")
	}
	return rows[0]
}

func originSnapshot237(t *testing.T, row capturedBusiness227, legacy bool) (string, Snapshot, BusinessCheck) {
	t.Helper()
	dir := t.TempDir()
	for n, file := range row.Files {
		if Hash(file.Bytes) != file.SHA || !SafeRelative(n) {
			t.Fatal("source pin")
		}
		if e := AtomicWrite(filepath.Join(dir, n), file.Bytes); e != nil {
			t.Fatal(e)
		}
	}
	session := &unifiedSession{q: Request{Path: dir, LegacyReplayOriginForEvaluation: legacy}, r: Report{Quality: &QualityReport{}}}
	if e := snapshotStage(context.Background(), session); e != nil || len(session.r.Quality.BusinessChecks) != 1 {
		t.Fatal("snapshot", e)
	}
	return dir, session.source, session.r.Quality.BusinessChecks[0]
}

func TestV237ActualAttributionRequiresFieldCorrectionAndPreservesLegacy(t *testing.T) {
	row := originRow237(t)
	_, s, c := originSnapshot237(t, row, false)
	if c.Origin237 == nil || c.Origin237.CommentStatus != "NO_BOUNDED_NONEMPTY_MARKER_CLAUSE_IN_SOURCE_COMMENTS" || c.Origin237.CheckID != c.ID || c.Origin237.PolicyPointer != "/replay_protection/claimNote" {
		t.Fatal("typed provenance absent", string(JSON(c)))
	}
	before := string(JSON(row.Proposal))
	out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{row.Proposal}, sdkReference(s))
	if e == nil || out[0].Status != "UNRESOLVED" || !strings.Contains(strings.Join(out[0].Checks, "|"), replayOriginCode237+":basis") || string(JSON(out[0].Proposal)) != before {
		t.Fatal("unsupported source attribution accepted or raw rewritten", e, string(JSON(out)))
	}
	w := out[0].QualityClaims227[0]
	if w.Code != replayOriginCode237 || w.Field != "basis" || w.TextDigest != Hash([]byte(row.Proposal.Basis)) || w.Quote != row.Proposal.Basis[w.Start:w.End] || w.SourceDigest != s.Digest {
		t.Fatal("prose binding", string(JSON(w)))
	}
	for _, ev := range w.Evidence {
		if ValidateEvidence(s, ev) != nil {
			t.Fatal("source-policy-comment evidence not bound")
		}
	}
	_, old, oldc := originSnapshot237(t, row, true)
	prior, e := applyBusinessReview(old, []BusinessCheck{oldc}, []BusinessDecision{row.Proposal}, sdkReference(old))
	if e != nil || oldc.Origin237 != nil || prior[0].Status != row.Check.Status || strings.Contains(string(JSON(prior)), "requirement_origin237") {
		t.Fatal("original236 policy drift", e, string(JSON(prior)))
	}
}

func TestV237AttributionFieldsAndLanguageControls(t *testing.T) {
	row := originRow237(t)
	for _, tc := range []struct {
		name, text string
		blocked    bool
	}{
		{"actual", row.Proposal.Basis, true},
		{"chinese", "源代码明确要求首次使用写入非空持久标记。", true},
		{"english", "Source code explicitly requires a non-empty marker on first use.", true},
		{"comment_claim", "源码注释声明非空标记要求。", true},
		{"policy", "显式重放策略要求非空标记；源码声明每个ticket至多成功一次。", false},
		{"derived", "现有seen非空判重实现需要可区分未使用的标记；源码只声明至多成功一次。", false},
		{"ban", "不要说源码声明非空标记要求。", false},
		{"negated", "不能说源码声明非空标记。", false},
		{"english_ban", "Do not claim that source code requires a nonempty marker.", false},
		{"criticism", "原建议“源码声明非空标记”不准确，应区分策略与实现。", false},
		{"no_attribution", "应将原标记值替换为常量，并保留SDK错误检查。", false},
	} {
		for _, field := range []string{"basis", "preconditions", "suggestion"} {
			t.Run(tc.name+"/"+field, func(t *testing.T) {
				_, s, c := originSnapshot237(t, row, false)
				d := row.Proposal
				d.Basis = "来源：显式策略及有界源码检查。"
				d.Preconditions = "SDK相关读写返回nil错误。"
				d.Suggestion = goodInputAdvice230
				setBusinessField229(&d, field, tc.text)
				w, _ := replayOriginQuality237(s, c, d)
				if (len(w) > 0) != tc.blocked {
					t.Fatal(tc.name, field, string(JSON(w)))
				}
			})
		}
	}
}

func TestV237CommentMentionNeverMeansSemanticAuthority(t *testing.T) {
	row := originRow237(t)
	for _, comment := range []string{"// The implementation needs a nonempty marker.\n", "// No nonempty marker requirement is declared.\n", "// 源码未声明非空标记要求。\n"} {
		changed := row
		changed.Files = map[string]struct {
			SHA   string `json:"sha256"`
			Bytes []byte `json:"bytes"`
		}{}
		for n, f := range row.Files {
			if n == "entry.go" {
				f.Bytes = append([]byte(comment), f.Bytes...)
				f.SHA = Hash(f.Bytes)
			}
			changed.Files[n] = f
		}
		_, s, c := originSnapshot237(t, changed, false)
		if c.Origin237 == nil || c.Origin237.CommentStatus != "LEXICAL_MENTION_PRESENT_REQUIRES_CONTENT_REVIEW" || !strings.Contains(c.Origin237.Scope, "not external business authority") {
			t.Fatal("comment became authority", string(JSON(c.Origin237)))
		}
		w, _ := replayOriginQuality237(s, c, row.Proposal)
		if len(w) != 0 {
			t.Fatal("finite absence check applied to present ambiguous mention")
		}
	}
}

func TestV237SourcePolicyCacheAndCancellationBinding(t *testing.T) {
	row := originRow237(t)
	for _, mode := range []string{"source_digest", "source_bytes", "policy", "cache_comment", "foreign_check", "cancel_before", "cancel_after", "unsupported"} {
		t.Run(mode, func(t *testing.T) {
			_, s, c := originSnapshot237(t, row, false)
			switch mode {
			case "source_digest":
				s.Digest = Hash([]byte("foreign"))
			case "source_bytes":
				s.Manifest.Files[0].Data = append([]byte{}, s.Manifest.Files[0].Data...)
				s.Manifest.Files[0].Data[0] = '!'
			case "policy":
				s.Policy.Replays[c.Function] = ReplayRequirement{Identifier: "foreign", Namespace: "foreign"}
			case "cache_comment":
				s.replayOriginContext237.Comments[0].Quote = "forged"
			case "foreign_check":
				c.Requirement.Namespace = "foreign"
			case "cancel_before":
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				s.replayOriginContext237 = buildReplayOriginContext237(ctx, s)
			case "cancel_after":
				ctx, cancel := context.WithCancel(context.Background())
				s.replayOriginContext237 = buildReplayOriginContext237(ctx, s)
				cancel()
			case "unsupported":
				c.SourceStatus = "UNSUPPORTED_FLOW"
			}
			if replayOrigin237(s, c) != nil {
				t.Fatal("stale or foreign origin accepted", mode)
			}
			w, checks := replayOriginQuality237(s, c, row.Proposal)
			if len(w) != 0 || len(checks) != 1 || checks[0] != "BUSINESS_REPLAY_ORIGIN_UNAVAILABLE" {
				t.Fatal("unavailable origin silently accepted", mode, string(JSON(checks)))
			}
		})
	}
}

func TestV237BoundOriginFieldPlanAndCorrection(t *testing.T) {
	row := originRow237(t)
	_, s, c := originSnapshot237(t, row, false)
	checked, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{row.Proposal}, sdkReference(s))
	if e == nil {
		t.Fatal("expected initial attribution failure")
	}
	plan, _, e := buildBusinessFieldPlan229(s, []BusinessCheck{c}, []BusinessDecision{row.Proposal}, checked, map[string]bool{c.ID: true})
	if e != nil || len(plan.Items) != 1 || plan.Items[0].Origin237 == nil || len(plan.Items[0].Targets) != 1 || plan.Items[0].Targets[0].Field != "basis" {
		t.Fatal("missing typed origin/one failed field", e, string(JSON(plan)))
	}
	if replayOriginRepairPrompt237(s, plan, "prefix") != "prefix"+replayOriginRepairContract237 {
		t.Fatal("correction lacks source attribution guidance")
	}
	p := plan.Items[0]
	target := p.Targets[0]
	good := correctedOriginBasis237
	out := BusinessFieldRepairOutput229{SourceDigest: s.Digest, PlanDigest: Hash(JSON(plan)), Corrections: []BusinessFieldCorrection229{{CheckID: c.ID, OriginalDecisionDigest: p.OriginalDecisionDigest, Disposition: p.SourceSupportedDisposition, EvidenceIDs: append([]string{}, p.CopyExactIdentifiers.EvidenceIDs...), CauseIDs: append([]string{}, p.CopyExactIdentifiers.CauseIDs...), RepairActions: append([]string{}, p.CopyExactIdentifiers.RepairActions...), Edits: []BusinessFieldEdit229{{"basis", target.OriginalTextDigest, good}}}}}
	merged, changes, e := mergeBusinessFieldOutput229(s, []BusinessCheck{c}, []BusinessDecision{row.Proposal}, checked, map[string]bool{c.ID: true}, plan, out)
	if e != nil || len(changes) != 1 || merged[0].Preconditions != row.Proposal.Preconditions || merged[0].Suggestion != row.Proposal.Suggestion {
		t.Fatal("selective correction changed unrelated text", e)
	}
	final, e := applyBusinessReview(s, []BusinessCheck{c}, merged, sdkReference(s))
	if e != nil || final[0].Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" {
		t.Fatal("source-supported correction rejected", e, string(JSON(final)))
	}
}

func TestV237ReadonlyOriginFourConcurrent(t *testing.T) {
	row := originRow237(t)
	_, s, c := originSnapshot237(t, row, false)
	before := string(JSON(c))
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 12; j++ {
				o := replayOrigin237(s, c)
				if o == nil || o.SourceDigest != s.Digest {
					t.Error("concurrent origin drift")
				}
				w, _ := replayOriginQuality237(s, c, row.Proposal)
				if len(w) != 1 {
					t.Error("concurrent guard drift")
				}
			}
		}()
	}
	wg.Wait()
	if string(JSON(c)) != before {
		t.Fatal("shared readonly check mutated")
	}
}

func TestV237SameRunOneFieldCorrectionAndNoExtraApproval(t *testing.T) {
	row := originRow237(t)
	for _, mode := range []string{"good", "still_bad", "append_disclaimer", "stale_prior", "legacy236", "unknown_usage"} {
		t.Run(mode, func(t *testing.T) {
			dir, _, _ := originSnapshot237(t, row, false)
			calls := 0
			caller := func(ctx context.Context, _ ModelConfig, prompt string, input, output interface{}) (Usage, error) {
				calls++
				usage := Usage{Requests: 1, InputTokens: 20, OutputTokens: 20, CostKnownUSD: mode != "unknown_usage"}
				if calls <= 2 {
					raw := row.Report.Quality.Calls[calls-1].RawOutput
					if tap, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
						tap(raw)
					}
					if e := json.Unmarshal([]byte(raw), output); e != nil {
						t.Fatal(e)
					}
					return usage, nil
				}
				if calls != 3 || !strings.Contains(prompt, replayOriginRepairContract237) {
					t.Fatal("unbounded or wrong correction", calls)
				}
				data := input.(map[string]interface{})
				plan := data["business_field_repair_plan229"].(*BusinessFieldRepairPlan229)
				if len(plan.Items) != 1 || plan.Items[0].Origin237 == nil || len(plan.Items[0].Targets) != 1 || plan.Items[0].Targets[0].Field != "basis" || data["files"] == nil {
					t.Fatal("unbound origin or unrelated field correction")
				}
				p := plan.Items[0]
				field := p.Targets[0]
				text := correctedOriginBasis237
				if mode == "still_bad" {
					text = row.Proposal.Basis
				}
				if mode == "append_disclaimer" {
					text = row.Proposal.Basis + correctedOriginBasis237
				}
				result := BusinessFieldRepairOutput229{SourceDigest: plan.SourceDigest, PlanDigest: Hash(JSON(plan)), Corrections: []BusinessFieldCorrection229{{CheckID: p.CheckID, OriginalDecisionDigest: p.OriginalDecisionDigest, Disposition: p.SourceSupportedDisposition, EvidenceIDs: append([]string{}, p.CopyExactIdentifiers.EvidenceIDs...), CauseIDs: append([]string{}, p.CopyExactIdentifiers.CauseIDs...), RepairActions: append([]string{}, p.CopyExactIdentifiers.RepairActions...), Edits: []BusinessFieldEdit229{{"basis", field.OriginalTextDigest, text}}}}}
				if mode == "stale_prior" {
					result.Corrections[0].Edits[0].OriginalTextDigest = Hash([]byte("other"))
				}
				if tap, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
					tap(string(JSON(result)))
				}
				*output.(*BusinessFieldRepairOutput229) = result
				return usage, nil
			}
			store := Store{Root: t.TempDir()}
			r, e := runUnified(context.Background(), store, Request{Path: dir, Project: "origin237", Mode: "audit", Model: qualityTestConfig(), LegacyReplayOriginForEvaluation: mode == "legacy236"}, caller)
			want, wantCalls := "PARTIAL", 3
			if mode == "good" || mode == "legacy236" {
				want = "COMPLETE"
			}
			if mode == "legacy236" || mode == "unknown_usage" {
				wantCalls = 2
			}
			if e != nil || r.Quality.Execution != want || calls != wantCalls || len(r.Quality.Calls) != wantCalls {
				t.Fatal("same Run gate or bounded call drift", mode, e, calls, r.Quality.Execution)
			}
			if r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Quality.SourceExecuted || r.Gate != "REVIEW_REQUIRED" || r.SourceDigest != row.Report.SourceDigest {
				t.Fatal("approval or source drift")
			}
			if r.Quality.Calls[1].RawOutput != row.Report.Quality.Calls[1].RawOutput {
				t.Fatal("original rejected reply replaced")
			}
			if mode == "good" {
				d := r.Quality.BusinessChecks[0].Proposal
				if d == nil || d.Basis != correctedOriginBasis237 || d.Preconditions != row.Proposal.Preconditions || d.Suggestion != row.Proposal.Suggestion {
					t.Fatal("wrong fields replaced")
				}
			}
		})
	}
}

func BenchmarkV237BoundOriginContext(b *testing.B) {
	row := originRow237(b)
	dir := b.TempDir()
	for n, f := range row.Files {
		if e := AtomicWrite(filepath.Join(dir, n), f.Bytes); e != nil {
			b.Fatal(e)
		}
	}
	session := &unifiedSession{q: Request{Path: dir}, r: Report{Quality: &QualityReport{}}}
	if e := snapshotStage(context.Background(), session); e != nil {
		b.Fatal(e)
	}
	source := session.source
	check := session.r.Quality.BusinessChecks[0]
	expected := string(JSON(replayOrigin237(source, check)))
	for _, cached := range []bool{false, true} {
		name := "reparse_each_check"
		if cached {
			name = "request_cached"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			var last string
			for i := 0; i < b.N; i++ {
				s := source
				if !cached {
					s.replayOriginContext237 = buildReplayOriginContext237(context.Background(), s)
				}
				last = string(JSON(replayOrigin237(s, check)))
			}
			if last != expected {
				b.Fatal("cache changed provenance")
			}
		})
	}
}

func BenchmarkV237SnapshotOriginAblation(b *testing.B) {
	row := originRow237(b)
	dir := b.TempDir()
	for n, f := range row.Files {
		if e := AtomicWrite(filepath.Join(dir, n), f.Bytes); e != nil {
			b.Fatal(e)
		}
	}
	for _, legacy := range []bool{true, false} {
		name := "current237"
		if legacy {
			name = "legacy236"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			valid := false
			for i := 0; i < b.N; i++ {
				session := &unifiedSession{q: Request{Path: dir, LegacyReplayOriginForEvaluation: legacy}, r: Report{Quality: &QualityReport{}}}
				if e := snapshotStage(context.Background(), session); e != nil {
					b.Fatal(e)
				}
				valid = session.source.Digest == row.Report.SourceDigest && len(session.r.Quality.BusinessChecks) == 1 && (session.r.Quality.BusinessChecks[0].Origin237 == nil) == legacy
			}
			if !valid {
				b.Fatal("source or declared ablation semantics changed")
			}
		})
	}
}

func TestV237Stopped32TopicDiagnosticsPreserveAllDenominators(t *testing.T) {
	raw, e := os.ReadFile("testdata/v237/stopped32-origin-corpus.json")
	if e != nil || Hash(raw) != "b6950eb7a86cf6c9f2ed752453cb80a652e2e9d4bc48b495943143640dc1140b" {
		t.Fatal("captured32 input pin", e)
	}
	var rows []struct {
		CaseID       string `json:"case_id"`
		ReportID     string `json:"report_id"`
		Engine       string `json:"engine_version"`
		SourceDigest string `json:"source_digest"`
		Files        map[string]struct {
			SHA   string `json:"sha256"`
			Bytes []byte `json:"bytes"`
		} `json:"source_files"`
		Decisions []struct {
			Function   string            `json:"function"`
			OriginalID string            `json:"original_check_id"`
			Proposal   *BusinessDecision `json:"proposal"`
		} `json:"original_business"`
	}
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 32 {
		t.Fatal("all32 reports required")
	}
	results := []map[string]interface{}{}
	cases := map[string]bool{}
	fields, diagnosed, unavailable := 0, 0, 0
	for _, row := range rows {
		dir := t.TempDir()
		for n, f := range row.Files {
			if !SafeRelative(n) || Hash(f.Bytes) != f.SHA {
				t.Fatal("source pin")
			}
			if e := AtomicWrite(filepath.Join(dir, n), f.Bytes); e != nil {
				t.Fatal(e)
			}
		}
		session := &unifiedSession{q: Request{Path: dir}, r: Report{Quality: &QualityReport{}}}
		if e := snapshotStage(context.Background(), session); e != nil || session.source.Digest != row.SourceDigest {
			t.Fatal("inert source snapshot mismatch", e)
		}
		cases[row.CaseID] = true
		for _, original := range row.Decisions {
			if original.Proposal == nil {
				continue
			}
			fields += 3
			var check *BusinessCheck
			for i := range session.r.Quality.BusinessChecks {
				c := &session.r.Quality.BusinessChecks[i]
				if c.Function == original.Function {
					check = c
				}
			}
			if check == nil || check.SourceStatus == "UNSUPPORTED_FLOW" {
				unavailable++
				continue
			}
			w, codes := replayOriginQuality237(session.source, *check, *original.Proposal)
			if len(w) > 0 {
				diagnosed++
				results = append(results, map[string]interface{}{"case_id": row.CaseID, "report_id": row.ReportID, "original_engine": row.Engine, "original_check_id": original.OriginalID, "current_check_id": check.ID, "witnesses": w, "checks": codes})
			}
		}
	}
	if len(cases) != 16 || diagnosed != 1 || results[0]["report_id"] != "6fe75b6103b44fa91d3f98f5b5d3b0eb" {
		t.Fatal("unexpected topic scope requires review", string(JSON(results)))
	}
	value := map[string]interface{}{"status": "CAPTURED32_MARKER_ATTRIBUTION_TOPIC_DIAGNOSED", "reports": 32, "unique_known_sources": 16, "proposed_business_fields": fields, "diagnosed_proposals": diagnosed, "unsupported_or_missing_current_functions": unavailable, "results": results, "actual_provider_requests": 0, "original_scores_unchanged": true, "scope": "Only attribution-specific scan of existing exposed report fields with pinned source bytes. Current check IDs are explicit diagnostic mappings, not reapproval of original decisions or changed original reports. No new inference, whole-report semantic grade, unknown accuracy or independent human review."}
	if path := os.Getenv("AUDIT_ORIGIN237_OBSERVATIONS"); path != "" {
		if e := os.WriteFile(path, JSON(value), 0600); e != nil {
			t.Fatal(e)
		}
	}
}

func TestV237CompositeOriginAndInputRestrictionRequireBothFieldEdits(t *testing.T) {
	row := capturedInput230(t)[0]
	_, s, c := originSnapshot237(t, row, false)
	checked, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{row.Proposal}, sdkReference(s))
	if e == nil {
		t.Fatal("two distinct defects were accepted")
	}
	codes := strings.Join(checked[0].Checks, "|")
	if !strings.Contains(codes, replayOriginCode237+":basis") || !strings.Contains(codes, businessInputCode230+":suggestion") {
		t.Fatal("one quality dimension hidden", codes)
	}
	selected := map[string]bool{c.ID: true}
	plan, _, e := buildBusinessFieldPlan229(s, []BusinessCheck{c}, []BusinessDecision{row.Proposal}, checked, selected)
	if e != nil || len(plan.Items[0].Targets) != 2 {
		t.Fatal("both failed fields required", e)
	}
	p := plan.Items[0]
	reply := BusinessFieldRepairOutput229{SourceDigest: s.Digest, PlanDigest: Hash(JSON(plan)), Corrections: []BusinessFieldCorrection229{{CheckID: c.ID, OriginalDecisionDigest: p.OriginalDecisionDigest, Disposition: p.SourceSupportedDisposition, EvidenceIDs: append([]string{}, p.CopyExactIdentifiers.EvidenceIDs...), CauseIDs: append([]string{}, p.CopyExactIdentifiers.CauseIDs...), RepairActions: append([]string{}, p.CopyExactIdentifiers.RepairActions...), Edits: []BusinessFieldEdit229{}}}}
	for _, target := range p.Targets {
		text := correctedOriginBasis237
		if target.Field == "suggestion" {
			text = goodInputAdvice230
		}
		reply.Corrections[0].Edits = append(reply.Corrections[0].Edits, BusinessFieldEdit229{target.Field, target.OriginalTextDigest, text})
	}
	merged, changes, e := mergeBusinessFieldOutput229(s, []BusinessCheck{c}, []BusinessDecision{row.Proposal}, checked, selected, plan, reply)
	if e != nil || len(changes) != 2 {
		t.Fatal("full two-field rewrite rejected", e)
	}
	if final, e := applyBusinessReview(s, []BusinessCheck{c}, merged, sdkReference(s)); e != nil || final[0].Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" {
		t.Fatal("two-field correction not revalidated", e)
	}
	reply.Corrections[0].Edits = reply.Corrections[0].Edits[:1]
	if _, _, e := mergeBusinessFieldOutput229(s, []BusinessCheck{c}, []BusinessDecision{row.Proposal}, checked, selected, plan, reply); e == nil {
		t.Fatal("one corrected field disguised missing other correction")
	}
}

func TestV237NoExplicitReplayPolicySkipsOriginParsing(t *testing.T) {
	_, s, _ := originSnapshot237(t, originRow237(t), false)
	s.Policy.Replays = map[string]ReplayRequirement{}
	if buildReplayOriginContext237(context.Background(), s) != nil {
		t.Fatal("unneeded source-comment parse without explicit replay policy")
	}
}
