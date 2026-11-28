package audit

import (
	"fmt"
	"strings"
)

type ContentCorrection struct {
	Target string `json:"target_id"`
	Field  string `json:"field"`
	Before string `json:"before"`
	After  string `json:"after"`
	Basis  string `json:"basis"`
	Actor  string `json:"actor"`
	At     string `json:"at"`
}
type CorrectionRequest struct {
	FindingID    string `json:"finding_id,omitempty"`
	CandidateID  string `json:"candidate_id,omitempty"`
	Field        string `json:"field"`
	Text         string `json:"text"`
	Basis        string `json:"basis"`
	Actor        string `json:"actor"`
	SourceDigest string `json:"source_digest"`
}

// Local editorial correction creates a new immutable report. It never grants
// semantic approval, verifies a patch, changes evidence/category or calls a model.
func (s Store) CorrectContent(id string, q CorrectionRequest) (Report, error) {
	old, _, e := s.Load(id)
	if e != nil {
		return Report{}, e
	}
	if q.SourceDigest != old.SourceDigest {
		return Report{}, fmt.Errorf("SOURCE_BINDING_MISMATCH")
	}
	if q.Actor != "LOCAL_OPERATOR" && q.Actor != "DEVELOPMENT_ASSISTANT" {
		return Report{}, fmt.Errorf("CORRECTION_ACTOR_REQUIRED")
	}
	if strings.TrimSpace(q.Text) == "" || len(q.Text) > 7200 || strings.TrimSpace(q.Basis) == "" || len(q.Basis) > 2000 {
		return Report{}, fmt.Errorf("CORRECTION_TEXT_OR_BASIS_INVALID")
	}
	source, e := s.Source(id)
	if e != nil || source.Digest != old.SourceDigest {
		return Report{}, fmt.Errorf("SNAPSHOT_CHANGED")
	}
	previous, target := "", ""
	found := false
	if q.Field == "basis" {
		if old.Quality == nil || q.CandidateID == "" || q.FindingID != "" {
			return Report{}, fmt.Errorf("CANDIDATE_TARGET_REQUIRED")
		}
		for i, c := range old.Quality.Candidates {
			if c.ID == q.CandidateID {
				previous = c.Basis
				old.Quality.Candidates[i].Basis = q.Text
				found = true
				target = c.ID
			}
		}
	} else {
		if q.FindingID == "" || q.CandidateID != "" {
			return Report{}, fmt.Errorf("FINDING_TARGET_REQUIRED")
		}
		if q.Field != "reason" && q.Field != "preconditions" && q.Field != "suggestion" {
			return Report{}, fmt.Errorf("CORRECTION_FIELD_FORBIDDEN")
		}
		for i, f := range old.Findings {
			if f.ID == q.FindingID {
				if ValidateEvidence(source, f.Evidence) != nil {
					return Report{}, fmt.Errorf("SOURCE_EVIDENCE_INVALID")
				}
				switch q.Field {
				case "reason":
					previous = f.Reason
					old.Findings[i].Reason = q.Text
				case "preconditions":
					previous = f.Preconditions
					old.Findings[i].Preconditions = q.Text
					if old.Quality != nil {
						for j, c := range old.Quality.Candidates {
							if c.Draft.ID == f.ID || c.Original.ID == f.ID {
								old.Quality.Candidates[j].PreconditionBinding = nil
							}
						}
					}
				case "suggestion":
					previous = f.Suggestion
					old.Findings[i].Suggestion = q.Text
				}
				found = true
				target = f.ID
			}
		}
	}
	if !found || previous == q.Text {
		return Report{}, fmt.Errorf("CORRECTION_TARGET_MISSING_OR_NO_CHANGE")
	}
	old.ContentCorrections = append(old.ContentCorrections, ContentCorrection{target, q.Field, previous, q.Text, q.Basis, q.Actor, Now()})
	old.Supersedes = id
	old.ID = NewID()
	old.Revision++
	old.GeneratedAt = Now()
	if old.Quality != nil && old.Quality.EffectScopePolicy == EffectScopePolicy {
		// Load already verified the old immutable report. Editorial changes need
		// fresh text bindings, never reuse the old proof or certify the new prose.
		old.Quality.EffectScopes = nil
		for _, f := range old.Findings {
			old.Quality.EffectScopes = append(old.Quality.EffectScopes, sourceEffectScope(source, f))
		}
	}
	SetAlerts(&old)
	return old, s.Save(old, source)
}
