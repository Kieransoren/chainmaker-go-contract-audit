package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEffectScopeCapabilityBoundary(t *testing.T) {
	s, f := adviceReferenceFinding(t)
	v := sourceEffectScope(s, f)
	if v == nil || v.Dependency == nil {
		t.Fatal("missing exact source dependency")
	}
	if err := VerifyEffectScopeLevel(s, f, v, "NECESSARY_SOURCE_CONDITION_ONLY"); err != nil {
		t.Fatal(err)
	}
	for _, level := range []string{"SDK_EXECUTED", "SDK_RETURNED_NIL", "LEDGER_COMMITTED", "PROSE_VERIFIED", "PATCH_VALIDATED", "SOURCE_LOCAL_VALUE_FLOW", ""} {
		t.Run(level, func(t *testing.T) {
			if VerifyEffectScopeLevel(s, f, v, level) == nil {
				t.Fatal("unsupported elevation")
			}
		})
	}
	// Correctly bound metadata must not turn false text into certified semantics.
	f.Reason = "PutState 返回 nil，因此已经证明真实账本提交成功。"
	v = sourceEffectScope(s, f)
	if v == nil || v.ProseSemantics != "UNVERIFIED" || v.LedgerCommit != "NOT_OBSERVED" || VerifyEffectScopeLevel(s, f, v, "PROSE_VERIFIED") == nil {
		t.Fatal("metadata certified prose")
	}
}

func TestEffectScopeRejectsTamperingAndReuse(t *testing.T) {
	s, f := adviceReferenceFinding(t)
	v := sourceEffectScope(s, f)
	for _, tc := range []struct {
		name   string
		change func(*EffectScope)
	}{
		{"source", func(x *EffectScope) { x.SourceDigest = strings.Repeat("0", 64) }},
		{"policy", func(x *EffectScope) { x.BusinessPolicySHA = strings.Repeat("0", 64) }},
		{"sdk-reference", func(x *EffectScope) { x.SDKReferenceSHA = strings.Repeat("0", 64) }},
		{"sdk-observed", func(x *EffectScope) { x.SDKExecution = "RETURNED_NIL" }},
		{"commit", func(x *EffectScope) { x.LedgerCommit = "COMMITTED" }},
		{"prose", func(x *EffectScope) { x.ProseSemantics = "VERIFIED" }},
		{"patch", func(x *EffectScope) { x.PatchExecution = "PASS" }},
		{"dependency-call", func(x *EffectScope) { x.Dependency.WriteEvidence.Quote = "other.PutState()" }},
		{"dependency-condition", func(x *EffectScope) { x.Dependency.Required = "no assumptions" }},
		{"dependency-removed", func(x *EffectScope) { x.Dependency = nil }},
		{"version", func(x *EffectScope) { x.Policy = "future" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var x EffectScope
			if err := json.Unmarshal(JSON(v), &x); err != nil {
				t.Fatal(err)
			}
			tc.change(&x)
			x.ID = ""
			x.ID = "es_" + Hash(JSON(x))
			if VerifyEffectScope(s, f, &x) == nil {
				t.Fatal("tampered record accepted even with recomputed ID")
			}
		})
	}
	t.Run("stale-text", func(t *testing.T) {
		f2 := f
		f2.Preconditions += " extra"
		if VerifyEffectScope(s, f2, v) == nil {
			t.Fatal("stale text accepted")
		}
	})
	t.Run("different-policy", func(t *testing.T) {
		s2 := s
		s2.Policy = Policy{Numeric: map[string]Range{"body": {Min: 0, Max: 5}}}
		if VerifyEffectScope(s2, f, v) == nil {
			t.Fatal("cross policy accepted")
		}
	})
	t.Run("bad-digest", func(t *testing.T) {
		s2 := s
		s2.Digest = strings.Repeat("0", 64)
		if sourceEffectScope(s2, f) != nil {
			t.Fatal("bad digest accepted")
		}
	})
	t.Run("mutated-bytes", func(t *testing.T) {
		s2 := s
		s2.Manifest.Files = append([]File(nil), s.Manifest.Files...)
		s2.Manifest.Files[0].Data = []byte("tampered")
		if sourceEffectScope(s2, f) != nil {
			t.Fatal("modified bytes accepted")
		}
	})
	t.Run("wrong-location", func(t *testing.T) {
		f2 := f
		f2.Evidence.Quote = "not in source"
		if sourceEffectScope(s, f2) != nil {
			t.Fatal("invalid evidence accepted")
		}
	})
	t.Run("snapshot-reload", func(t *testing.T) {
		plain := Snapshot{Manifest: s.Manifest, Digest: s.Digest, Policy: s.Policy}
		if VerifyEffectScope(plain, f, v) != nil {
			t.Fatal("depends on transient flags or cache")
		}
	})
}

func TestEffectScopeUnresolvedDependency(t *testing.T) {
	s, f := adviceReferenceFinding(t)
	f.Category = "CM-G06"
	v := sourceEffectScope(s, f)
	if v == nil || v.Dependency != nil || v.SDKCondition != "UNRESOLVED" || VerifyEffectScopeLevel(s, f, v, "NECESSARY_SOURCE_CONDITION_ONLY") == nil {
		t.Fatal("missing dependency promoted")
	}
}

func TestEffectScopeUnifiedPersistenceAndRepair(t *testing.T) {
	_, f := adviceReferenceFinding(t)
	f.Suggestion = adviceBadDeletion
	calls := 0
	caller := func(_ context.Context, _ ModelConfig, p string, input, output interface{}) (Usage, error) {
		calls++
		if !strings.Contains(string(JSON(input)), "host_effect_scope_contract") {
			t.Fatal("missing model boundary")
		}
		if p == discoveryContract {
			output.(*ModelOutput).Findings = []ModelFinding{{Category: f.Category, Evidence: f.Evidence, Reason: f.Reason, Preconditions: f.Preconditions, Suggestion: f.Suggestion}}
		} else {
			if !strings.Contains(string(JSON(input)), "NECESSARY_SOURCE_CONDITION_ONLY") {
				t.Fatal("missing conditional packet")
			}
			for _, v := range input.(map[string]interface{})["candidates"].([]map[string]interface{}) {
				d := ReviewDecision{ID: v["candidate_id"].(string), Disposition: "accept", Basis: "旧值影响本地字符串构造。"}
				if calls >= 3 {
					good := adviceGoodReference
					d.Disposition = "revise"
					d.Patch = &ReviewPatch{Suggestion: &good}
				}
				output.(*ReviewOutput).Decisions = append(output.(*ReviewOutput).Decisions, d)
			}
		}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
	}
	store := Store{Root: t.TempDir()}
	r, err := runUnified(context.Background(), store, Request{Path: filepath.Join("testdata", "precondition-effect", "source"), Project: "effect-scope", Mode: "audit", Model: qualityTestConfig()}, caller)
	if err != nil || r.Quality == nil || calls != 3 || len(r.Findings) != 1 {
		t.Fatalf("workflow err=%v calls=%d", err, calls)
	}
	if r.Findings[0].Suggestion != adviceGoodReference || r.Quality.Execution != "COMPLETE" || r.Gate != "REVIEW_REQUIRED" {
		t.Fatal("lost correction or review boundary")
	}
	loaded, _, err := store.Load(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Source(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = validateReportEffectScopes(s, loaded); err != nil {
		t.Fatal(err)
	}
	if len(loaded.Quality.EffectScopes) != 1 || loaded.Quality.EffectScopes[0].FindingSHA != effectFindingSHA(loaded.Findings[0]) {
		t.Fatal("scope not bound to final revised text")
	}
	if !strings.Contains(Markdown(loaded), "真实账本提交未观测") {
		t.Fatal("missing report boundary")
	}
	// Persisted replay must reject model-like self-certified execution metadata.
	d, _ := store.Dir(r.ID)
	loaded.Quality.EffectScopes[0].LedgerCommit = "COMMITTED"
	if err = os.WriteFile(filepath.Join(d, "report.json"), JSON(loaded), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = store.Load(r.ID); err == nil {
		t.Fatal("tampered stored scope accepted")
	}
	other := Store{Root: t.TempDir()}
	if err = other.Save(loaded, s); err == nil {
		t.Fatal("tampered scope saved")
	}
	// Historical reports remain readable, without receiving new scope evidence.
	_, old := preconditionEffectFixture(t)
	legacy := Store{Root: t.TempDir()}
	if err = legacy.Save(old, s); err != nil {
		t.Fatal(err)
	}
	l, _, err := legacy.Load(old.ID)
	if err != nil || l.Quality.EffectScopePolicy != "" || len(l.Quality.EffectScopes) != 0 {
		t.Fatal("historical evidence rewritten", err)
	}
}
