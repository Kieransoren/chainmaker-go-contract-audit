package web

import (
	"byns/audit/audit"
	"byns/delivery/presentation"
	"byns/delivery/review"
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestContentReviewHTTPBindingIsolationAndRawDownload(t *testing.T) {
	input := t.TempDir()
	os.WriteFile(filepath.Join(input, "main.go"), []byte("package p\nimport \"time\"\nfunc f()int64{return time.Now().Unix()}\n"), 0600)
	store := audit.Store{Root: t.TempDir()}
	r, e := audit.Run(context.Background(), store, audit.Request{Path: input, Project: "owned review HTTP", Mode: "audit", Model: audit.ModelConfig{Kind: "mock"}})
	if e != nil {
		t.Fatal(e)
	}
	_, raw, _ := store.Load(r.ID)
	server := New(store, t.TempDir())
	call := func(method, suffix, token string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/reports/"+r.ID+suffix, bytes.NewReader(body))
		req.Host = "localhost:8080"
		req.Header.Set("X-Audit-Token", token)
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, req)
		return w
	}
	if w := call("GET", "/content-review", "", nil); w.Code != 403 {
		t.Fatal("missing session accepted")
	}
	template := call("GET", "/content-review-template?actor=DEVELOPMENT_ASSISTANT", server.Token, nil)
	var q review.Request
	if template.Code != 200 || json.Unmarshal(template.Body.Bytes(), &q) != nil {
		t.Fatal(template.Code, template.Body.String())
	}
	q.Notes = "source-scoped local HTTP review"
	for i := range q.Fields {
		q.Fields[i].Decision = "SUPPORTED_WITH_LIMITS"
		q.Fields[i].Notes = "source reviewed; no SDK/patch execution"
		if strings.HasSuffix(q.Fields[i].Path, "/reason") {
			q.Fields[i].Decision = "REVISE"
		}
	}
	w := call("POST", "/content-review", server.Token, audit.JSON(q))
	if w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	var state review.State
	json.Unmarshal(w.Body.Bytes(), &state)
	if state.Status != "REVISE" {
		t.Fatal(state)
	}
	if w = call("POST", "/content-review", server.Token, audit.JSON(q)); w.Code != 409 {
		t.Fatal("same stale request wrote twice")
	}
	if w = call("POST", "/content-review", server.Token, []byte(`{"version":"a","version":"b"}`)); w.Code != 400 {
		t.Fatal("duplicate keys accepted")
	}
	w = call("GET", "/reading-data", server.Token, nil)
	var data presentation.ReadingData
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &data) != nil || data.ContentReview.Record.ReviewID != state.Record.ReviewID || data.RawSHA != audit.Hash(raw) {
		t.Fatal(w.Code, w.Body.String())
	}
	if data.Original.Findings[0].Reason != r.Findings[0].Reason || data.Report.Findings[0].Reason == r.Findings[0].Reason {
		t.Fatal("raw/current presentation confused")
	}
	if w = call("GET", "/download", server.Token, nil); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), raw) {
		t.Fatal("raw report changed")
	}
	if w = call("GET", "/markdown", server.Token, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "内容需修订") {
		t.Fatal(w.Code, w.Body.String())
	}
	dir, _ := store.Dir(r.ID)
	files, _ := filepath.Glob(filepath.Join(dir, "content-review-*.json"))
	os.WriteFile(files[0], []byte("{}"), 0600)
	for _, path := range []string{"/content-review", "/reading-data", "/markdown"} {
		if w = call("GET", path, server.Token, nil); w.Code != 409 {
			t.Fatal("tamper fallback", path, w.Code)
		}
	}
	if w = call("GET", "/download", server.Token, nil); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), raw) {
		t.Fatal("forensic original unavailable")
	}
}
