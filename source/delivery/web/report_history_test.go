package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"byns/audit/audit"
	"byns/delivery/review"
)

func TestHistoryRefersToVerifiedHumanReviewOfMatchingResult(t *testing.T) {
	store := audit.Store{Root: t.TempDir()}
	input := t.TempDir()
	file := filepath.Join(input, "main.go")
	scan := func(source string) audit.Report {
		t.Helper()
		if err := os.WriteFile(file, []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
		report, err := audit.Run(context.Background(), store, audit.Request{
			Path: input, Project: "review history", Version: "v1",
			Mode: "audit", Model: audit.ModelConfig{Kind: "off"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	const source = "package p\nimport \"time\"\nfunc f() int64 { return time.Now().Unix() }\n"
	first := scan(source)
	q, err := review.Template(store, first.ID, "LOCAL_OPERATOR")
	if err != nil {
		t.Fatal(err)
	}
	q.Notes = "人工核对原报告的源码行与适用条件"
	if _, err := review.Write(store, first.ID, q); err != nil {
		t.Fatal(err)
	}
	same := scan(source)
	changed := scan("package p\nfunc f() int64 { return 0 }\n")
	s := New(store, t.TempDir())
	req := httptest.NewRequest(http.MethodGet, "http://localhost/api/report-history", nil)
	req.Header.Set("X-Audit-Token", s.Token)
	response := httptest.NewRecorder()
	s.Handler().ServeHTTP(response, req)
	var rows []historyReport
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &rows) != nil || len(rows) != 3 {
		t.Fatalf("history: %d %s", response.Code, response.Body.String())
	}
	want := map[string]string{first.ID: "DIRECT", same.ID: "SAME_RESULT", changed.ID: "HISTORICAL"}
	for _, row := range rows {
		if row.Review == nil || row.Review.Match != want[row.ID] || row.Review.ReportID != first.ID {
			t.Fatalf("unexpected history state: %+v %+v", row, row.Review)
		}
	}
	for _, r := range []audit.Report{same, changed} {
		state, err := review.Inspect(store, r.ID)
		if err != nil || state.Record != nil {
			t.Fatalf("review reference became a stored approval for the new report: %v", err)
		}
	}
}
