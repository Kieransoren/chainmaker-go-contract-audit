package web

import (
	"byns/audit/audit"
	"byns/delivery/presentation"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV238ReadonlyOriginRouteAuthAndImmutableExports(t *testing.T) {
	raw, e := os.ReadFile("../../engine/app-unified/audit/testdata/v238/origin-report.json")
	if e != nil {
		t.Fatal(e)
	}
	var report audit.Report
	if json.Unmarshal(raw, &report) != nil {
		t.Fatal("pinned report")
	}
	store := audit.Store{Root: t.TempDir()}
	path := filepath.Join(store.Root, report.ID, "report.json")
	if e := audit.AtomicWrite(path, raw); e != nil {
		t.Fatal(e)
	}
	server := New(store, t.TempDir())
	request := func(method, suffix, token, host string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/reports/"+report.ID+suffix, nil)
		r.Host = host
		r.Header.Set("X-Audit-Token", token)
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, r)
		return w
	}
	for _, tc := range []struct {
		method, suffix, token, host string
		code                        int
	}{
		{"GET", "/origins", "", "localhost:8080", 403},
		{"GET", "/origins", server.Token, "evil.example", 403},
		{"GET", "/origins", server.Token, "localhost:8080", 200},
		{"POST", "/origins", server.Token, "localhost:8080", 404},
	} {
		w := request(tc.method, tc.suffix, tc.token, tc.host)
		if w.Code != tc.code {
			t.Fatal("route/auth drift", tc, w.Code, w.Body.String())
		}
	}
	view := request("GET", "/origins", server.Token, "localhost:8080")
	expected := audit.OriginPresentations238(report)
	var got audit.OriginViews238
	if json.Unmarshal(view.Body.Bytes(), &got) != nil || string(audit.JSON(got)) != string(audit.JSON(expected)) {
		t.Fatal("API projection differs from Markdown projection")
	}
	md := request("GET", "/markdown", server.Token, "localhost:8080")
	if md.Code != 200 || md.Body.String() != presentation.Render(report, audit.Hash(raw)) || !strings.Contains(md.Body.String(), expected.Origins[0].Summary) {
		t.Fatal("Markdown mismatch")
	}
	downloaded := request("GET", "/download", server.Token, "localhost:8080")
	if downloaded.Code != 200 || downloaded.Body.String() != string(raw) {
		t.Fatal("original JSON changed")
	}
	after, e := os.ReadFile(path)
	if e != nil || string(after) != string(raw) {
		t.Fatal("GET projection mutated stored report")
	}
}
