package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

func TestLocalDisclosureBindsFindingAndSurvivesReopen(t *testing.T) {
	store := audit.Store{Root: t.TempDir()}
	input := t.TempDir()
	if err := os.WriteFile(filepath.Join(input, "main.go"), []byte("package p\nimport \"time\"\nfunc f() int64 {return time.Now().Unix()}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := audit.Run(context.Background(), store, audit.Request{
		Path: input, Project: "local disclosure", Mode: "audit", Model: audit.ModelConfig{Kind: "off"},
	})
	if err != nil || len(report.Findings) != 1 {
		t.Fatal("missing static fixture finding", err)
	}
	root := t.TempDir()
	server := New(store, t.TempDir())
	server.LocalDisclosures = &disclosure.LocalLedger{Root: root}
	call := func(method, path string, payload map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "http://localhost"+path, bytes.NewReader(audit.JSON(payload)))
		r.Header.Set("X-Audit-Token", server.Token)
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, r)
		return w
	}
	base := "/api/reports/" + report.ID
	finding := report.Findings[0].ID
	preview := call(http.MethodGet, base+"/disclosure-candidate?finding_id="+finding, nil)
	var ids map[string]string
	if preview.Code != http.StatusOK || json.Unmarshal(preview.Body.Bytes(), &ids) != nil ||
		!disclosure.ValidID(ids["disclosure_id"]) {
		t.Fatal(preview.Code, preview.Body.String())
	}
	path := "/api/disclosures/" + ids["disclosure_id"]
	if w := call(http.MethodGet, path, nil); w.Code != http.StatusNotFound {
		t.Fatal("preview wrote a disclosure", w.Code)
	}
	payload := map[string]string{"finding_id": finding}
	if w := call(http.MethodPost, base+"/local-disclosure", payload); w.Code != http.StatusForbidden {
		t.Fatalf("registration accepted without a role: %d %s", w.Code, w.Body)
	}
	roleTokens := make(map[string]string)
	for _, role := range []string{disclosure.LocalReporter, disclosure.LocalMaintainer, disclosure.LocalAdmin} {
		w := call(http.MethodPost, "/api/disclosures/local-identity", map[string]string{"role": role})
		var session map[string]string
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &session) != nil || session["role"] != role || session["role_token"] == "" {
			t.Fatalf("role not issued: %d %s", w.Code, w.Body)
		}
		roleTokens[role] = session["role_token"]
	}
	payload["role_token"] = roleTokens[disclosure.LocalMaintainer]
	if w := call(http.MethodPost, base+"/local-disclosure", payload); w.Code != http.StatusForbidden {
		t.Fatalf("registration accepted from maintainer: %d %s", w.Code, w.Body)
	}
	payload["role_token"] = roleTokens[disclosure.LocalReporter]
	register := call(http.MethodPost, base+"/local-disclosure", payload)
	var saved disclosure.LocalTimeline
	if register.Code != http.StatusOK || json.Unmarshal(register.Body.Bytes(), &saved) != nil ||
		saved.ID != ids["disclosure_id"] || saved.State != registry.Registered || len(saved.Events) != 1 ||
		saved.Backend != disclosure.LocalBackend || saved.FindingID != finding || saved.Events[0].Role != disclosure.LocalReporter {
		t.Fatal(register.Code, register.Body.String())
	}
	if repeated := call(http.MethodPost, base+"/local-disclosure", payload); repeated.Code != http.StatusOK ||
		!bytes.Equal(repeated.Body.Bytes(), register.Body.Bytes()) {
		t.Fatal("retry added a second registration")
	}
	wrong := call(http.MethodPost, path+"/local-stage", map[string]string{"expected_state": registry.Fixed, "note": "stale", "role_token": roleTokens[disclosure.LocalAdmin]})
	if wrong.Code != http.StatusConflict {
		t.Fatal("expected-state check failed", wrong.Code)
	}
	for i, expected := range []string{registry.Registered, registry.Acknowledged, registry.Fixed} {
		required := []string{disclosure.LocalMaintainer, disclosure.LocalMaintainer, disclosure.LocalAdmin}[i]
		input := map[string]string{"expected_state": expected, "note": "local operator record", "role_token": roleTokens[disclosure.LocalReporter]}
		if w := call(http.MethodPost, path+"/local-stage", input); w.Code != http.StatusForbidden {
			t.Fatalf("wrong role advanced %s: %d %s", expected, w.Code, w.Body)
		}
		input["role_token"] = roleTokens[required]
		w := call(http.MethodPost, path+"/local-stage", input)
		if w.Code != http.StatusOK {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	server = New(store, t.TempDir())
	server.LocalDisclosures = &disclosure.LocalLedger{Root: root}
	w := call(http.MethodGet, path, nil)
	var reopened disclosure.LocalTimeline
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &reopened) != nil ||
		reopened.State != registry.Disclosed || len(reopened.Events) != 4 || reopened.Report != saved.Report {
		t.Fatal(w.Code, w.Body.String())
	}
	for i, role := range []string{disclosure.LocalReporter, disclosure.LocalMaintainer, disclosure.LocalMaintainer, disclosure.LocalAdmin} {
		if reopened.Events[i].Role != role {
			t.Fatalf("incorrect role on step %d: %s", i+1, reopened.Events[i].Role)
		}
	}
}
