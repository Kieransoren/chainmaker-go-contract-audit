package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	if online := request(path+"?ledger=online", true); online.Code != http.StatusServiceUnavailable {
		t.Fatalf("online lookup without a chain: %d %s", online.Code, online.Body)
	}
	server.DemoDisclosures = reader
	chain := &missingDisclosureReader{}
	server.Disclosures = chain
	server.DisclosureChainID, server.DisclosureContract = "chain1", "audit_test"
	if offline := request(path+"?ledger=offline", true); offline.Code != http.StatusOK || chain.calls != 0 {
		t.Fatalf("offline lookup should only read the demo: %d %s", offline.Code, offline.Body)
	}
	if online := request(path+"?ledger=online", true); online.Code != http.StatusNotFound || chain.calls != 1 {
		t.Fatalf("online lookup should only read the chain: %d %s", online.Code, online.Body)
	}
	if invalid := request(path+"?ledger=other", true); invalid.Code != http.StatusBadRequest || chain.calls != 1 {
		t.Fatalf("unknown ledger should be rejected: %d %s", invalid.Code, invalid.Body)
	}
}

type missingDisclosureReader struct {
	disclosure.Reader
	calls int
}

func (m *missingDisclosureReader) LookupDisclosure(context.Context, string) (registry.Disclosure, error) {
	m.calls++
	return registry.Disclosure{}, errors.New("NOT_FOUND")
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
	readLinkedReview := func() *localRiskReview {
		t.Helper()
		w := call(http.MethodGet, path+"/local-review", nil)
		var view struct{ Review *localRiskReview }
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &view) != nil {
			t.Fatalf("linked review: %d %s", w.Code, w.Body)
		}
		return view.Review
	}
	if readLinkedReview() != nil {
		t.Fatal("unreviewed finding has a linked review")
	}
	reviewed, err := store.Review(report.ID, finding, "CONFIRMED", "linked review")
	if err != nil {
		t.Fatal(err)
	}
	unrelated, err := audit.Run(context.Background(), store, audit.Request{
		Path: input, Project: "local disclosure", Mode: "audit", Model: audit.ModelConfig{Kind: "off"},
	})
	if err != nil || len(unrelated.Findings) != 1 || unrelated.SourceDigest != report.SourceDigest || unrelated.Findings[0].ID != finding {
		t.Fatal("unrelated scan did not reproduce the same finding", err)
	}
	if _, err := store.Review(unrelated.ID, finding, "DISMISSED", "unrelated review"); err != nil {
		t.Fatal(err)
	}
	if review := readLinkedReview(); review == nil || review.ReportID != reviewed.ID || review.Reason != "linked review" {
		t.Fatalf("wrong linked review: %+v", review)
	}
	superseding, err := store.Review(reviewed.ID, finding, "DISMISSED", "new linked review")
	if err != nil {
		t.Fatal(err)
	}
	if review := readLinkedReview(); review == nil || review.ReportID != superseding.ID || review.Decision != "DISMISSED" {
		t.Fatalf("latest linked review was not returned: %+v", review)
	}
	revisedBase := "/api/reports/" + superseding.ID
	preview = call(http.MethodGet, revisedBase+"/disclosure-candidate?finding_id="+finding, nil)
	if preview.Code != http.StatusOK || json.Unmarshal(preview.Body.Bytes(), &ids) != nil || ids["disclosure_id"] != saved.ID {
		t.Fatal("revision preview changed the disclosure number", preview.Code, preview.Body)
	}
	if repeated := call(http.MethodPost, revisedBase+"/local-disclosure", payload); repeated.Code != http.StatusOK ||
		!bytes.Equal(repeated.Body.Bytes(), register.Body.Bytes()) {
		t.Fatal("registering from a revision changed the disclosure", repeated.Code, repeated.Body)
	}
	if timelines, err := server.LocalDisclosures.List(); err != nil || len(timelines) != 1 {
		t.Fatalf("expected one saved disclosure: %d, %v", len(timelines), err)
	}
	if queried := call(http.MethodGet, path, nil); queried.Code != http.StatusOK || !bytes.Equal(queried.Body.Bytes(), register.Body.Bytes()) {
		t.Fatal("reading a review changed the disclosure timeline")
	}
	worklist := func(role string, expected string) {
		t.Helper()
		w := call(http.MethodPost, "/api/disclosures/local-worklist", map[string]string{"role_token": roleTokens[role]})
		var rows []struct{ ID, State string }
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &rows) != nil {
			t.Fatalf("worklist for %s: %d %s", role, w.Code, w.Body)
		}
		if expected == "" && len(rows) != 0 || expected != "" &&
			(len(rows) != 1 || rows[0].ID != saved.ID || rows[0].State != expected) {
			t.Fatalf("unexpected worklist for %s: %+v", role, rows)
		}
	}
	worklist(disclosure.LocalReporter, registry.Registered)
	worklist(disclosure.LocalMaintainer, registry.Registered)
	worklist(disclosure.LocalAdmin, "")
	same, err := audit.Run(context.Background(), store, audit.Request{
		Path: input, Project: "local disclosure", Parent: report.ID, Mode: "audit", Model: audit.ModelConfig{Kind: "off"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(input, "main.go"), []byte("package p\nfunc f() int64 {return 0}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	repaired, err := audit.Run(context.Background(), store, audit.Request{
		Path: input, Project: "local disclosure", Parent: superseding.ID, Mode: "audit", Model: audit.ModelConfig{Kind: "off"},
	})
	if err != nil {
		t.Fatal(err)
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
		if expected == registry.Acknowledged {
			choices := call(http.MethodGet, path+"/repair-reports", nil)
			if choices.Code != http.StatusOK || !strings.Contains(choices.Body.String(), repaired.ID) ||
				strings.Contains(choices.Body.String(), same.ID) {
				t.Fatal("expected to list the changed source associated with the report revision", choices.Body)
			}
			for _, bad := range []string{"", report.ID, same.ID} {
				input["fix_report_id"] = bad
				if w := call(http.MethodPost, path+"/local-stage", input); w.Code != http.StatusBadRequest {
					t.Fatalf("non-repair report %q accepted: %d %s", bad, w.Code, w.Body)
				}
			}
			input["fix_report_id"] = repaired.ID
		}
		w := call(http.MethodPost, path+"/local-stage", input)
		if w.Code != http.StatusOK {
			t.Fatal(w.Code, w.Body.String())
		}
		if expected == registry.Acknowledged {
			worklist(disclosure.LocalMaintainer, "")
			worklist(disclosure.LocalAdmin, registry.Fixed)
		}
	}
	worklist(disclosure.LocalAdmin, registry.Disclosed)
	worklist(disclosure.LocalReporter, registry.Disclosed)

	// Older workbenches registered each revision independently.
	_, revisedRaw, err := store.Load(reviewed.ID)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := server.LocalDisclosures.Register(audit.AnchorFrom(reviewed, revisedRaw),
		reviewed.Findings[0], saved.FindingDigest, "original legacy note")
	if err != nil || legacy.ID == saved.ID {
		t.Fatalf("legacy registration fixture: %v", err)
	}
	independentRevision, err := store.Review(unrelated.ID, finding, "CONFIRMED", "separate scan")
	if err != nil {
		t.Fatal(err)
	}
	if w := call(http.MethodPost, "/api/reports/"+independentRevision.ID+"/local-disclosure", payload); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}
	type worklistRow struct {
		ID       string   `json:"id"`
		Previous []string `json:"previous_ids"`
	}
	list := func(reportID string) []worklistRow {
		t.Helper()
		var rows []worklistRow
		w := call(http.MethodPost, "/api/disclosures/local-worklist", map[string]string{
			"role_token": roleTokens[disclosure.LocalReporter], "report_id": reportID,
		})
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &rows) != nil {
			t.Fatal(w.Code, w.Body.String())
		}
		return rows
	}
	if rows := list(superseding.ID); len(rows) != 1 || rows[0].ID != saved.ID ||
		len(rows[0].Previous) != 1 || rows[0].Previous[0] != legacy.ID {
		t.Fatalf("same report revisions did not share a worklist row: %+v", rows)
	}
	if rows := list(unrelated.ID); len(rows) != 1 || rows[0].ID != registry.DisclosureID(unrelated.ID, saved.FindingDigest) {
		t.Fatalf("independent scan was not kept separate: %+v", rows)
	}
	if rows := list(""); len(rows) != 2 {
		t.Fatalf("incorrect grouped count across reports: %+v", rows)
	}
	w := call(http.MethodGet, "/api/disclosures/"+legacy.ID, nil)
	var previous disclosure.LocalTimeline
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &previous) != nil ||
		!bytes.Equal(audit.JSON(previous), audit.JSON(legacy)) {
		t.Fatal("legacy ID no longer resolves to its own record", w.Code, w.Body)
	}
	if w := call(http.MethodGet, "/api/disclosures/"+legacy.ID+"/local-review", nil); w.Code != http.StatusOK ||
		!strings.Contains(w.Body.String(), "new linked review") {
		t.Fatal("legacy ID no longer resolves to the latest review in the lineage", w.Code, w.Body)
	}
	server = New(store, t.TempDir())
	server.LocalDisclosures = &disclosure.LocalLedger{Root: root}
	w = call(http.MethodGet, path, nil)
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
	_, repairedRaw, err := store.Load(repaired.ID)
	if err != nil {
		t.Fatal(err)
	}
	fix := reopened.Events[2].Fix
	if fix == nil || fix.ID != repaired.ID || fix.Hash != audit.Hash(repairedRaw) || fix.SourceDigest != repaired.SourceDigest {
		t.Fatalf("saved repair binding: %+v", fix)
	}
}
