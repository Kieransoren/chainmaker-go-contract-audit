package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"byns/audit/audit"
	"byns/audit/registry"
	"byns/delivery/disclosure"
)

func TestDisclosureTimelineInWorkbench(t *testing.T) {
	server := New(audit.Store{Root: t.TempDir()}, t.TempDir())
	reader, id, err := disclosure.Demo()
	if err != nil {
		t.Fatal(err)
	}
	server.Disclosures, server.DemoDisclosureID = reader, id
	request := func(route string, session bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://localhost"+route, nil)
		if session {
			req.Header.Set("X-Audit-Token", server.Token)
		}
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, req)
		return response
	}
	page := request("/", false)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "披露时间线") || !strings.Contains(page.Body.String(), id) {
		t.Fatal("workbench did not expose the demo timeline")
	}
	path := "/api/disclosures/" + id
	if result := request(path, false); result.Code != http.StatusForbidden {
		t.Fatal("session check was not enforced")
	}
	if result := request("/api/disclosures/"+strings.Repeat("0", 64), true); result.Code != http.StatusNotFound {
		t.Fatalf("unknown disclosure: %d %s", result.Code, result.Body.String())
	}
	got := request(path, true)
	var view disclosure.Timeline
	if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &view) != nil {
		t.Fatalf("timeline: %d %s", got.Code, got.Body.String())
	}
	if view.ID != id || view.State != registry.Disclosed || view.Backend != "offline-demo" ||
		view.PublicBrief == "" || len(view.Events) != 4 || view.Report.RulesetVersion != "1" ||
		view.RuleStatus != "MATCH" || view.Rule == nil || view.Rule.Digest != view.Report.RuleDigest {
		t.Fatalf("invalid timeline: %+v", view)
	}
	for _, step := range view.Events {
		if step.Block != nil || step.EvidenceStatus != "UNVERIFIED" {
			t.Fatal("offline timestamp displayed as verified block time")
		}
	}
}
