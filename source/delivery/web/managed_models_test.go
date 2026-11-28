package web

import (
	"byns/audit/audit"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManagedModelSelectionRejectsUnapprovedPathsAndUnloadedScans(t *testing.T) {
	root := t.TempDir()
	fixtures := map[string]string{
		"sample 中文.gguf":             "GGUFmodel-fixture",
		"sample-00002-of-00002.gguf": "GGUFshard-fixture",
		"notes.txt":                  "not a model",
	}
	for name, body := range fixtures {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := New(audit.Store{Root: t.TempDir()}, t.TempDir())
	s.EnableManagedModels(filepath.Join(root, "unused-runner"), root)
	defer s.managedModels.close()
	request := func(method, route, body, token string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, route, strings.NewReader(body))
		r.Host = "localhost:8787"
		r.Header.Set("X-Audit-Token", token)
		record := httptest.NewRecorder()
		s.Handler().ServeHTTP(record, r)
		if record.Code != want {
			t.Fatalf("%s got %d, want %d: %s", route, record.Code, want, record.Body.String())
		}
		return record.Body.String()
	}
	request(http.MethodGet, "/api/local-model", "", "", http.StatusForbidden)
	list := request(http.MethodGet, "/api/local-model", "", s.Token, http.StatusOK)
	if !strings.Contains(list, "sample 中文.gguf") || strings.Contains(list, "00002-of") || strings.Contains(list, root) {
		t.Fatal("unexpected project model listing", list)
	}
	for _, payload := range []string{
		`{"file":"../outside.gguf"}`,
		`{"file":"sample-00002-of-00002.gguf"}`,
		`{"endpoint":"http://127.0.0.1:5"}`,
	} {
		want := http.StatusConflict
		if strings.Contains(payload, "endpoint") {
			want = http.StatusBadRequest
		}
		request(http.MethodPost, "/api/local-model", payload, s.Token, want)
	}
	body := `{"project":"audit sample","mode":"audit","ai":"gguf","files":[{"path":"main.go","text":"package p"}]}`
	response := request(http.MethodPost, "/api/scans", body, s.Token, http.StatusConflict)
	if !strings.Contains(response, "LOCAL_MODEL_NOT_READY_OR_BUSY") {
		t.Fatal(response)
	}
	if _, err := validateGGUF(filepath.Join(root, "sample 中文.gguf")); err != nil {
		t.Fatal(err)
	}
}
