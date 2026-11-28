package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExactLineBindingPreservesProseAndOriginalUnicodeBytes(t *testing.T) {
	quote := "func f(){println(\"证据\")}\r"
	_, s := qualityFixture(t, "package p\r\n"+quote+"\n")
	raw := ModelFinding{Category: "CM-G05", Evidence: Evidence{File: "main.go", Start: 1, End: 2, StartLine: 8, EndLine: 9, Quote: quote}, Reason: "claim remains unproven", Preconditions: "conditional", Suggestion: "review"}
	before := string(JSON(raw))
	bound, witness := bindDiscoveryEvidence(s, raw, 7)
	if witness == nil || ValidateEvidence(s, bound.Evidence) != nil || witness.SourceDigest != s.Digest || witness.FindingIndex != 7 || string(JSON(witness.Original)) != before || string(JSON(raw)) != before {
		t.Fatal("lost original source/model binding", bound, witness)
	}
	bound.Evidence = raw.Evidence
	if string(JSON(bound)) != before {
		t.Fatal("host modified a model claim")
	}
	canonical := raw
	canonical.Evidence = witness.Bound
	if _, again := bindDiscoveryEvidence(s, canonical, 7); again != nil {
		t.Fatal("already-valid evidence was attributed to host repair")
	}
	raw.Evidence.Quote = strings.TrimSuffix(quote, "\r")
	canonical, crlf := bindDiscoveryEvidence(s, raw, 8)
	if crlf == nil || ValidateEvidence(s, canonical.Evidence) != nil || strings.HasSuffix(canonical.Evidence.Quote, "\r") {
		t.Fatal("CRLF delimiter confused with source content", canonical, crlf)
	}
}

func TestExactLineBindingFailsClosedForAmbiguousOrInventedAnchors(t *testing.T) {
	_, s := qualityFixture(t, "package p\nfunc f(){\nprintln(1)\nprintln(1)\nprintln(2)\n}\n")
	base := ModelFinding{Category: "CM-G05", Evidence: Evidence{File: "main.go", Start: 0, End: 1, Quote: "println(2)"}, Reason: "unproved", Preconditions: "conditional", Suggestion: "review"}
	for _, name := range []string{"duplicate", "partial", "whitespace", "invented", "foreign-file", "unknown-category", "missing-prose", "oversize"} {
		t.Run(name, func(t *testing.T) {
			raw := base
			switch name {
			case "duplicate":
				raw.Evidence.Quote = "println(1)"
			case "partial":
				raw.Evidence.Quote = "println(2"
			case "whitespace":
				raw.Evidence.Quote = " println(2)"
			case "invented":
				raw.Evidence.Quote = "println(3)"
			case "foreign-file":
				raw.Evidence.File = "../main.go"
			case "unknown-category":
				raw.Category = "CM-G99"
			case "missing-prose":
				raw.Preconditions = ""
			case "oversize":
				raw.Evidence.Quote = strings.Repeat("x", 12001)
			}
			got, witness := bindDiscoveryEvidence(s, raw, 0)
			if witness != nil || string(JSON(got)) != string(JSON(raw)) {
				t.Fatal("unbound proposal changed or admitted", got, witness)
			}
		})
	}
}

func TestBoundDiscoveryStillRequiresReviewAndNeverExecutesSource(t *testing.T) {
	dir, _ := qualityFixture(t, "package p\nfunc f(x int64)int8{return int8(x)}\n")
	calls := 0
	caller := func(_ context.Context, _ ModelConfig, prompt string, in, out interface{}) (Usage, error) {
		calls++
		if prompt == discoveryContract {
			out.(*ModelOutput).Findings = []ModelFinding{{Category: "CM-G05", Evidence: Evidence{File: "main.go", End: 1, Quote: "func f(x int64)int8{return int8(x)}"}, Reason: "unproved numeric candidate", Preconditions: "conditional", Suggestion: "review numeric bounds"}}
		} else {
			cs := in.(map[string]interface{})["candidates"].([]map[string]interface{})
			f := cs[0]["finding"].(Finding)
			if f.Evidence.StartLine != 2 || f.Reason != "unproved numeric candidate" {
				t.Fatal("review did not receive the original claim and bound anchor")
			}
			out.(*ReviewOutput).Decisions = []ReviewDecision{{ID: "candidate-0001", Disposition: "unresolved", Basis: "insufficient semantic evidence"}}
		}
		return Usage{Requests: 1}, nil
	}
	r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "exact line recovery", Mode: "audit", Model: qualityTestConfig()}, caller)
	if e != nil || calls != 2 || len(r.Quality.EvidenceBindings) != 1 || len(r.Quality.Candidates) != 1 || r.Quality.Candidates[0].Disposition != "unresolved" || r.Quality.Execution != "PARTIAL" || r.Gate != "REVIEW_REQUIRED" || r.Quality.Semantics != "UNREVIEWED" || r.Quality.SourceExecuted || r.Quality.FixVerification != "NOT_TESTED" {
		t.Fatal("source recovery bypassed the review gate", e, r)
	}
}

func TestRecordedV170DiscoveryLineBindings(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	paths, _ := filepath.Glob(filepath.Join(root, "outputs/quality-v1.7.0-mixed/block-*/checkpoint/attempt/store/*/*/report.json"))
	if root == "" || len(paths) == 0 {
		t.Skip("preserved v170 experiment not included")
	}
	if len(paths) != 28 {
		t.Fatal("partial recorded experiment", len(paths))
	}
	recovered := 0
	for _, path := range paths {
		var report Report
		raw, e := os.ReadFile(path)
		if e != nil || json.Unmarshal(raw, &report) != nil {
			t.Fatal(e, path)
		}
		source, e := SnapshotDir(filepath.Join(filepath.Dir(path), "source"))
		if e != nil || source.Digest != report.SourceDigest {
			t.Fatal("source pin mismatch", path, e)
		}
		for index, proposal := range report.Quality.RejectedModel {
			bound, witness := bindDiscoveryEvidence(source, proposal, index)
			if witness == nil || ValidateEvidence(source, bound.Evidence) != nil {
				t.Fatal("recorded exact line not recovered", path, proposal)
			}
			recovered++
		}
	}
	if recovered != 10 {
		t.Fatal("recorded denominator changed", recovered)
	}
	// This is discovery-gate replay only. New review inputs require new responses.
	t.Log("28 pinned reports; 10 coordinate-invalid proposals bound; no risk, prose or patch approval")
}
