package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"byns/audit/audit"
)

func TestProjectPickerStartsInProjectAndKeepsSelectedBytes(t *testing.T) {
	project := t.TempDir()
	examples := filepath.Join(project, "examples")
	root := filepath.Join(project, "demo-project", "outputs", "runs")
	for _, dir := range []string{examples, root} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	s := New(audit.Store{Root: root}, t.TempDir())
	s.ExamplesDir = examples
	id := audit.NewID()
	report, _ := s.Store.Dir(id)
	source := filepath.Join(report, "source")
	if err := os.MkdirAll(source, 0700); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ kind, reportID, want string }{
		{"source", id, examples}, {"source-dir", "", examples},
		{"report", id, report}, {"report", "", root},
		{"verify-dir", id, source},
	} {
		if got := s.pickerDirectory(row.kind, row.reportID); got != row.want {
			t.Fatalf("%s initial directory %q, want %q", row.kind, got, row.want)
		}
	}

	goFile := filepath.Join(source, "main.go")
	const code = "package p\r\n// 合成示例\r\n"
	if err := os.WriteFile(goFile, []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"source", "verify-dir"} {
		path := goFile
		if kind == "verify-dir" {
			path = source
		}
		files, err := readPickedFiles(kind, []string{path})
		if err != nil || len(files) != 1 || files[0].Path != "main.go" || string(files[0].Data) != code {
			t.Fatalf("%s: %v %+v", kind, err, files)
		}
	}
	if _, err := readPickedFiles("report", []string{goFile}); err == nil {
		t.Fatal("accepted a non-JSON report")
	}
}

func TestCancelProjectPickerReleasesSlot(t *testing.T) {
	dir := t.TempDir()
	filename := filepath.Join(dir, "report.json")
	if err := os.WriteFile(filename, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s := New(audit.Store{Root: dir}, t.TempDir())
	started := make(chan context.Context, 2)
	exited := make(chan struct{})
	s.projectPicker = &projectFilePicker{open: func(ctx context.Context, _ string, spec pickerSpec) ([]string, error) {
		started <- ctx
		if spec.directory {
			<-ctx.Done()
			close(exited)
			return nil, ctx.Err()
		}
		return []string{filename}, nil
	}}
	request := func(method, query, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/api/local-file-picker"+query, strings.NewReader(body))
		r.Host = "127.0.0.1"
		r.Header.Set("X-Audit-Token", s.Token)
		rw := httptest.NewRecorder()
		s.Handler().ServeHTTP(rw, r)
		if rw.Code != status {
			t.Fatalf("%s %s: status %d, response %s", method, query, rw.Code, rw.Body)
		}
		return rw
	}
	read := func(w *httptest.ResponseRecorder) filePick {
		t.Helper()
		var job filePick
		if err := json.Unmarshal(w.Body.Bytes(), &job); err != nil {
			t.Fatal(err)
		}
		return job
	}
	first := read(request(http.MethodPost, "", `{"kind":"verify-dir"}`, 202))
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("picker did not start")
	}
	busy := request(http.MethodPost, "", `{"kind":"report"}`, 409)
	var conflict map[string]string
	if err := json.Unmarshal(busy.Body.Bytes(), &conflict); err != nil || conflict["job"] != first.ID {
		t.Fatalf("busy response does not identify the active job: %s", busy.Body)
	}
	if job := read(request(http.MethodDelete, "?job="+first.ID, "", 200)); job.State != "CANCELLED" {
		t.Fatalf("unexpected cancel state: %s", job.State)
	}
	second := read(request(http.MethodPost, "", `{"kind":"report"}`, 202))
	select {
	case <-exited:
	case <-time.After(time.Second):
		t.Fatal("cancellation did not reach the original picker")
	}
	request(http.MethodDelete, "?job="+first.ID, "", 404)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		job := read(request(http.MethodGet, "?job="+second.ID, "", 200))
		if job.State == "READY" {
			if len(job.Files) != 1 || string(job.Files[0].Data) != "{}\n" {
				t.Fatalf("reopened picker returned different bytes: %+v", job.Files)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the second picker did not complete after canceling the first")
}
