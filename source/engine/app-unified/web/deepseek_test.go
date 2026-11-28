package web

import (
	"byns/audit/audit"
	"net/http/httptest"
	"strings"
	"testing"
)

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
