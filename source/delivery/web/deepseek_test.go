package web

import (
	"byns/audit/audit"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type deepSeekTestTransport func(*http.Request) (*http.Response, error)

func (transport deepSeekTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestDeepSeekPageKeyIsScopedToTheScan(t *testing.T) {
	const firstKey = "test-page-deepseek-first"
	const rejectedKey = "test-page-deepseek-rejected"
	oldTransport := http.DefaultTransport
	authorizations := make(chan string, 16)
	http.DefaultTransport = deepSeekTestTransport(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		if r.Method != http.MethodPost || r.URL.String() != "https://api.deepseek.com/chat/completions" {
			t.Error("DeepSeek request escaped its official destination")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || strings.Contains(string(body), firstKey) || strings.Contains(string(body), rejectedKey) {
			t.Error("credential leaked into the model prompt")
		}
		authorization := r.Header.Get("Authorization")
		authorizations <- authorization
		if authorization == "Bearer "+rejectedKey {
			return &http.Response{StatusCode: 401, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(rejectedKey))}, nil
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"choices":[{"message":{"content":"{\"findings\":[]}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))}, nil
	})
	t.Cleanup(func() { http.DefaultTransport = oldTransport })

	root := t.TempDir()
	s := New(audit.Store{Root: filepath.Join(root, "runs")}, filepath.Join(root, "work"))
	h := s.Handler()
	request := func(method, path, body string, wantCode int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "127.0.0.1:8080"
		r.Header.Set("X-Audit-Token", s.Token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		raw := w.Body.String()
		if w.Code != wantCode || strings.Contains(raw, firstKey) || strings.Contains(raw, rejectedKey) {
			t.Fatalf("unexpected response from %s, status %d", path, w.Code)
		}
		return raw
	}
	home := request("GET", "/", "", 200)
	if !strings.Contains(home, `id="deepseek-key" type="password"`) || !strings.Contains(home, `data-host-configured="false"`) {
		t.Fatal("normal launch must provide a masked page credential field")
	}
	input := func(key string) string {
		return string(audit.JSON(map[string]interface{}{
			"project": "page credential", "version": "v1", "ai": "deepseek", "checkpoint_id": audit.NewID(),
			"deepseek_key": key, "files": []map[string]string{{"path": "main.go", "text": "package p\nfunc f() string { return \"ok\" }\n"}},
		}))
	}
	if got := request("POST", "/api/scans", input(""), 400); !strings.Contains(got, "DEEPSEEK_KEY_REQUIRED") {
		t.Fatal("missing key did not get a dedicated error")
	}
	if got := request("POST", "/api/scans", input("embedded\nnewline"), 400); !strings.Contains(got, "DEEPSEEK_KEY_INVALID") {
		t.Fatal("invalid key did not get a dedicated error")
	}
	submit := func(key string) string {
		var job Job
		if err := json.Unmarshal([]byte(request("POST", "/api/scans", input(key), 202)), &job); err != nil || job.ID == "" {
			t.Fatal("missing job")
		}
		return job.ID
	}
	wait := func(id string) string {
		for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); {
			var job Job
			if err := json.Unmarshal([]byte(request("GET", "/api/scans/"+id, "", 200)), &job); err != nil || job.State == "FAILED" {
				t.Fatal("scan failed")
			}
			if job.State == "READY" {
				return request("GET", "/api/reports/"+job.ReportID, "", 200)
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("scan timed out")
		return ""
	}
	first, rejected := submit("  "+firstKey+"  "), submit(rejectedKey)
	if got := wait(first); !strings.Contains(got, `"provider":"deepseek-official"`) || strings.Contains(got, "MODEL_HTTP_401") {
		t.Fatal("the valid scan did not use its own credential")
	}
	if got := wait(rejected); !strings.Contains(got, "MODEL_HTTP_401") {
		t.Fatal("the rejected scan did not keep the authentication diagnostic")
	}
	seen := map[string]bool{}
	for len(authorizations) > 0 {
		seen[<-authorizations] = true
	}
	if len(seen) != 2 || !seen["Bearer "+firstKey] || !seen["Bearer "+rejectedKey] {
		t.Fatal("scan credentials were missing or crossed requests")
	}
	if got := request("POST", "/api/scans", input(""), 400); !strings.Contains(got, "DEEPSEEK_KEY_REQUIRED") {
		t.Fatal("the backend retained a page credential for future scans")
	}
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if strings.Contains(string(raw), firstKey) || strings.Contains(string(raw), rejectedKey) {
			t.Errorf("credential persisted in %s", filepath.Base(path))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDeepSeekHostConfigurationDoesNotExposeCredential(t *testing.T) {
	s := New(audit.Store{Root: t.TempDir()}, t.TempDir())
	if err := s.EnableDeepSeek("unit-test-credential"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", "/health"} {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = "localhost:8080"
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != 200 || strings.Contains(w.Body.String(), "unit-test-credential") {
			t.Fatal("secret exposed", w.Code)
		}
		if path == "/" && !strings.Contains(w.Body.String(), "DeepSeek 官方 API") {
			t.Fatal("paid choice missing")
		}
	}
	for _, item := range []struct {
		body   string
		status int
	}{
		{`{"project":"x","mode":"hybrid","ai":"deepseek","files":[{"path":"main.go","text":"package p"}]}`, 400},
		{`{"project":"x","mode":"assist","ai":"deepseek","endpoint":"https://evil.invalid","files":[{"path":"main.go","text":"package p"}]}`, 400},
		{`{"project":"x","mode":"assist","ai":"live","files":[{"path":"main.go","text":"package p"}]}`, 403},
	} {
		r := httptest.NewRequest("POST", "/api/scans", strings.NewReader(item.body))
		r.Host = "localhost:8080"
		r.Header.Set("X-Audit-Token", s.Token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != item.status {
			t.Fatal("unapproved provider request accepted", w.Code)
		}
	}
}
