package web

import (
	"byns/audit/audit"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestModuleUploadPreservesNestedMetadata(t *testing.T) {
	s := New(audit.Store{Root: filepath.Join(t.TempDir(), "runs")}, t.TempDir())
	files := []map[string]string{
		{"path": "go.mod", "text": "module example.org/library\n"},
		{"path": "go.sum", "text": ""},
		{"path": "library.go", "text": "package library\n"},
		{"path": "app/go.mod", "text": "module example.org/library/app\n"},
		{"path": "app/go.sum", "text": ""},
		{"path": "app/main.go", "text": "package main\nfunc main() {}\n"},
	}
	request := func(method, route, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, route, strings.NewReader(body))
		req.Host = "localhost:8080"
		req.Header.Set("X-Audit-Token", s.Token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		return w
	}
	scan := func(inputs []map[string]string) *httptest.ResponseRecorder {
		return request("POST", "/api/scans", string(audit.JSON(map[string]interface{}{
			"project": "modules", "mode": "audit", "ai": "off", "files": inputs,
		})))
	}
	for _, path := range []string{"app/other.mod", "app/go.work", "app/audit-policy.json", "../go.sum", "app/go.sum"} {
		if w := scan(append(files[:len(files):len(files)], map[string]string{"path": path, "text": ""})); w.Code != http.StatusBadRequest {
			t.Fatalf("unexpected admission of %q, status %d", path, w.Code)
		}
	}
	w := scan(files)
	var job Job
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &job) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	deadline := time.Now().Add(8*time.Second)
	for time.Now().Before(deadline) {
		w = request("GET", "/api/scans/"+job.ID, "")
		if err := json.Unmarshal(w.Body.Bytes(), &job); err != nil {
			t.Fatal(err)
		}
		if job.State == "READY" {
			return
		}
		if job.State == "FAILED" {
			t.Fatal(w.Body.String())
		}
		time.Sleep(10*time.Millisecond)
	}
	t.Fatal("multi-module upload did not produce a report")
}
