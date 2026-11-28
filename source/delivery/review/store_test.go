package review_test

import (
	"byns/audit/audit"
	"byns/delivery/review"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func fixture(t *testing.T) (audit.Store, audit.Report, []byte) {
	t.Helper()
	input := t.TempDir()
	source := "package p\nimport \"time\"\nfunc f()int64{return time.Now().Unix()}\n"
	os.WriteFile(filepath.Join(input, "main.go"), []byte(source), 0600)
	s, e := audit.SnapshotDir(input)
	if e != nil {
		t.Fatal(e)
	}
	start := strings.Index(source, "time.Now()")
	f := audit.Finding{ID: "finding-one", Category: "CM-G01", Title: "candidate", Origin: "LLM", Kind: "HEURISTIC", Evidence: audit.Evidence{File: "main.go", Start: start, End: start + len("time.Now()"), StartLine: 3, EndLine: 3, Quote: "time.Now()"}, Fact: "source quote verified; semantic claim unproven", Reason: "CURRENT_REASON", Preconditions: "CURRENT_PRECONDITIONS", Suggestion: "CURRENT_ADVICE", Review: "UNREVIEWED", Verification: "NOT_TESTED"}
	r := audit.Report{ID: audit.NewID(), Schema: audit.SchemaVersion, Revision: 1, GeneratedAt: audit.Now(), SourceDigest: s.Digest, Manifest: s.Manifest, RuleDigest: audit.RuleDigest(), Project: "owned content review", Mode: "audit", Gate: "REVIEW_REQUIRED", Findings: []audit.Finding{f}, Usage: audit.Usage{Requests: 2, InputTokens: 123}, Quality: &audit.QualityReport{Execution: "COMPLETE", Semantics: "UNREVIEWED", FixVerification: "NOT_TESTED", Candidates: []audit.CandidateRecord{{ID: "candidate-0001", Original: f, Draft: f, Disposition: "accept", Basis: "CURRENT_BASIS", Checks: []string{}}}}}
	store := audit.Store{Root: t.TempDir()}
	if e = store.Save(r, s); e != nil {
		t.Fatal(e)
	}
	_, raw, e := store.Load(r.ID)
	if e != nil {
		t.Fatal(e)
	}
	return store, r, raw
}
func complete(t *testing.T, store audit.Store, id string) review.Request {
	t.Helper()
	q, e := review.Template(store, id, "DEVELOPMENT_ASSISTANT")
	if e != nil {
		t.Fatal(e)
	}
	q.Notes = "source-scoped fixture review, not independent approval"
	for i := range q.Fields {
		q.Fields[i].Decision = "SUPPORTED_WITH_LIMITS"
		q.Fields[i].Notes = "fixed source inspected; execution not established"
	}
	return q
}
func TestContentReviewAppendOnlySourceTextBindingAndNoPromotion(t *testing.T) {
	store, r, raw := fixture(t)
	state, e := review.Inspect(store, r.ID)
	if e != nil || state.Status != "NOT_REVIEWED" || len(state.Fields) != 5 {
		t.Fatal(e, state)
	}
	q := complete(t, store, r.ID)
	q.Fields[0].Decision = "REVISE"
	q.Fields[0].Notes = "replace this unsupported statement"
	first, e := review.Write(store, r.ID, q)
	if e != nil || first.Status != "REVISE" || first.Record.Sequence != 1 {
		t.Fatal(e, first)
	}
	if _, e = review.Write(store, r.ID, q); e == nil {
		t.Fatal("stale base silently duplicated")
	}
	dir, _ := store.Dir(r.ID)
	files, _ := filepath.Glob(filepath.Join(dir, "content-review-*.json"))
	before, _ := os.ReadFile(files[0])
	next := complete(t, store, r.ID)
	second, e := review.Write(store, r.ID, next)
	if e != nil || second.Status != "LIMITED_ACCEPT" || second.Record.Sequence != 2 || second.Record.PreviousSHA != first.RecordSHA {
		t.Fatal(e, second)
	}
	old, _ := os.ReadFile(files[0])
	now, unchanged, e := store.Load(r.ID)
	if e != nil || !bytes.Equal(before, old) || !bytes.Equal(raw, unchanged) || now.Quality.Semantics != "UNREVIEWED" || now.Quality.FixVerification != "NOT_TESTED" || !reflect.DeepEqual(now.Usage, r.Usage) || now.Gate != "REVIEW_REQUIRED" {
		t.Fatal("review rewrote/promoted original")
	}
	for _, f := range second.Fields {
		if strings.Contains(f.Path, "/draft/") || strings.Contains(f.Path, "/original/") {
			t.Fatal("historical draft counted as current")
		}
	}
}
func TestContentReviewRejectsPartialForeignAndForgedClaims(t *testing.T) {
	for _, mode := range []string{"missing-field", "duplicate-field", "wrong-text", "foreign-report", "foreign-source", "wrong-actor", "full-accept", "no-notes", "unknown-version"} {
		t.Run(mode, func(t *testing.T) {
			store, r, raw := fixture(t)
			q := complete(t, store, r.ID)
			switch mode {
			case "missing-field":
				q.Fields = q.Fields[1:]
			case "duplicate-field":
				q.Fields[1] = q.Fields[0]
			case "wrong-text":
				q.Fields[0].TextSHA = strings.Repeat("0", 64)
			case "foreign-report":
				q.ReportSHA = strings.Repeat("0", 64)
			case "foreign-source":
				q.SourceDigest = strings.Repeat("0", 64)
			case "wrong-actor":
				q.Actor = "INDEPENDENT_AUDITOR"
			case "full-accept":
				q.Fields[0].Decision = "APPROVED"
			case "no-notes":
				q.Fields[0].Notes = ""
			case "unknown-version":
				q.CatalogVersion = "unknown"
			}
			if _, e := review.Write(store, r.ID, q); e == nil {
				t.Fatal("invalid review accepted")
			}
			_, after, _ := store.Load(r.ID)
			if !bytes.Equal(raw, after) {
				t.Fatal("rejection changed original")
			}
			dir, _ := store.Dir(r.ID)
			files, _ := filepath.Glob(filepath.Join(dir, "content-review-*.json"))
			if len(files) != 0 {
				t.Fatal("invalid review committed")
			}
		})
	}
}
func TestContentReviewConcurrentSameBaseCommitsOnce(t *testing.T) {
	store, r, _ := fixture(t)
	q := complete(t, store, r.ID)
	var successes int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, e := review.Write(store, r.ID, q); e == nil {
				atomic.AddInt32(&successes, 1)
			}
		}()
	}
	wg.Wait()
	if successes != 1 {
		t.Fatal("lost-update/duplicate review", successes)
	}
	state, e := review.Inspect(store, r.ID)
	if e != nil || state.Record.Sequence != 1 {
		t.Fatal(e, state)
	}
}
func TestContentReviewTamperAndChangedSourceFailClosed(t *testing.T) {
	for _, mode := range []string{"consistent-record-edit", "source-change", "linked-record", "history-gap", "linked-report"} {
		t.Run(mode, func(t *testing.T) {
			store, r, _ := fixture(t)
			if _, e := review.Write(store, r.ID, complete(t, store, r.ID)); e != nil {
				t.Fatal(e)
			}
			dir, _ := store.Dir(r.ID)
			files, _ := filepath.Glob(filepath.Join(dir, "content-review-*.json"))
			switch mode {
			case "consistent-record-edit":
				body, _ := os.ReadFile(files[0])
				var record review.Record
				json.Unmarshal(body, &record)
				record.Fields[0].Decision = "REVISE"
				record.Status = "REVISE"
				os.WriteFile(files[0], audit.JSON(record), 0600)
			case "source-change":
				os.WriteFile(filepath.Join(dir, "source/main.go"), []byte("package changed"), 0600)
			case "linked-record":
				body, _ := os.ReadFile(files[0])
				external := filepath.Join(t.TempDir(), "record.json")
				os.WriteFile(external, body, 0600)
				os.Remove(files[0])
				if e := os.Symlink(external, files[0]); e != nil {
					t.Fatal(e)
				}
			case "history-gap":
				name := filepath.Base(files[0])
				os.Rename(files[0], filepath.Join(dir, strings.Replace(name, "000001", "000002", 1)))
			case "linked-report":
				body, _ := os.ReadFile(filepath.Join(dir, "report.json"))
				external := filepath.Join(t.TempDir(), "report.json")
				os.WriteFile(external, body, 0600)
				os.Remove(filepath.Join(dir, "report.json"))
				if e := os.Symlink(external, filepath.Join(dir, "report.json")); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := review.Inspect(store, r.ID); e == nil {
				t.Fatal("invalid bound record accepted", mode)
			}
		})
	}
}
func TestContentReviewStrictJSONRejectsDuplicateUnknownAndTrailing(t *testing.T) {
	store, r, _ := fixture(t)
	raw := audit.JSON(complete(t, store, r.ID))
	for _, bad := range [][]byte{append(raw, []byte("{}")...), []byte(`{"version":"x","version":"y"}`), []byte(`{"extra":true}`), append(raw, 0xff), bytes.Repeat([]byte(" "), review.Limit+1)} {
		var q review.Request
		if e := review.JSON(bad, &q); e == nil {
			t.Fatal("bad JSON accepted")
		}
	}
}
