package web

import (
	"byns/audit/audit"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProjectLocalSourceSelection(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "examples")
	for name, text := range map[string]string{
		"examples/合约 v1/main.go":           "package main\n",
		"examples/合约 v1/main_test.go":      "package main\n",
		"examples/合约 v1/go.mod":            "module example.org/sample\n\ngo 1.18\n",
		"examples/合约 v1/audit-policy.json": "{}\n",
		"examples/合约 v1/README.md":         "workspace notes\n",
		"examples/合约 v1/private/local.go":  "package private\n",
		"outside/main.go":                  "package outside\n",
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	linked := os.Symlink(filepath.Join(root, "outside"), filepath.Join(input, "linked")) == nil

	s := New(audit.Store{Root: filepath.Join(root, "reports")}, filepath.Join(root, "uploads"))
	s.ExamplesDir = input
	get := func(path, token string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Host = "localhost:8787"
		r.Header.Set("X-Audit-Token", token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s returned %d, want %d: %s", path, w.Code, want, w.Body.String())
		}
		return w
	}
	get("/api/local-inputs", "", http.StatusForbidden)
	page := get("/", "", http.StatusOK)
	if !strings.Contains(page.Body.String(), "<option value=\"project\">项目本地目录") {
		t.Fatal("package source chooser is missing")
	}
	list := get("/api/local-inputs", s.Token, http.StatusOK)
	var names []string
	if err := json.Unmarshal(list.Body.Bytes(), &names); err != nil || len(names) != 1 || names[0] != "合约 v1" {
		t.Fatalf("unexpected project directories %s: %v", list.Body, err)
	}
	get("/api/local-inputs?folder=..%2Foutside", s.Token, http.StatusBadRequest)
	if linked {
		get("/api/local-inputs?folder=linked", s.Token, http.StatusNotFound)
	}
	selected := get("/api/local-inputs?folder=%E5%90%88%E7%BA%A6%20v1", s.Token, http.StatusOK)
	var files ScanInput
	if err := json.Unmarshal(selected.Body.Bytes(), &files.Files); err != nil {
		t.Fatal(err)
	}
	if len(files.Files) != 3 || files.Files[0].Path != "audit-policy.json" ||
		files.Files[1].Path != "go.mod" || files.Files[2].Path != "main.go" || files.Files[2].Text != "package main\n" {
		t.Fatalf("unexpected project files: %+v", files.Files)
	}
}
