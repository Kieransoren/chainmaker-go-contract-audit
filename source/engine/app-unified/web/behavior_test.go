package web

import (
	"byns/audit/audit"
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestBehaviorRecordCannotClaimUnrelatedReportOrSource(t *testing.T) {
	input := t.TempDir()
	os.WriteFile(filepath.Join(input, "main.go"), []byte("package p;func f(){}"), 0600)
	store := audit.Store{Root: t.TempDir()}
	old, e := audit.Run(context.Background(), store, audit.Request{Path: input, Project: "owned fixture", Mode: "rule"})
	if e != nil {
		t.Fatal(e)
	}
	fixed, e := audit.Run(context.Background(), store, audit.Request{Path: input, Project: "owned fixture", Mode: "rule", Parent: old.ID})
	if e != nil {
		t.Fatal(e)
	}
	s := New(store, t.TempDir())
	_, raw, e := store.Load(fixed.ID)
	if e != nil {
		t.Fatal(e)
	}
	dir, _ := store.Dir(fixed.ID)
	path := filepath.Join(dir, "behavior_validation.json")
	record := behaviorValidation{Version: "behavior-validation/1.0", Kind: "OWNED_FIXTURE_IN_MEMORY_SDK", Status: "PASS", ReportID: fixed.ID, ReportHash: audit.Hash(raw), SourceDigest: fixed.SourceDigest, Parent: old.ID, Group: "fixture", Scenarios: 2, TestRecord: "outputs/tests.jsonl", TestHash: audit.Hash([]byte("test log")), Limitations: "owned fake SDK only"}
	request := func(want int) {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/reports/"+fixed.ID+"/behavior-validation", nil)
		r.Host = "localhost:8080"
		r.Header.Set("X-Audit-Token", s.Token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("status %d want %d: %s", w.Code, want, w.Body.String())
		}
	}
	request(404)
	for _, field := range []string{"valid", "hash", "source", "parent", "scope", "path"} {
		t.Run(field, func(t *testing.T) {
			candidate := record
			want := 409
			switch field {
			case "valid":
				want = 200
			case "hash":
				candidate.ReportHash = audit.Hash([]byte("different report"))
			case "source":
				candidate.SourceDigest = audit.Hash([]byte("different source"))
			case "parent":
				candidate.Parent = fixed.ID
			case "scope":
				candidate.Kind = "REAL_CHAIN_VERIFIED"
			case "path":
				candidate.TestRecord = "../../secret.key"
			}
			if e := os.WriteFile(path, audit.JSON(candidate), 0600); e != nil {
				t.Fatal(e)
			}
			request(want)
		})
	}
}
