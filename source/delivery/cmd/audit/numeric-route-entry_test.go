package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"byns/audit/audit"
	"byns/delivery/web"
)

func TestNumericRouteAuditCLIAndWeb(t *testing.T) {
	corpus := os.Getenv("AUDIT_NUMERIC_ROUTE_CORPUS")
	if corpus == "" {
		t.Skip("requires pinned authored regression fixtures")
	}
	source := filepath.Join(corpus, "7b235020b417")
	root := t.TempDir()
	if e := os.WriteFile(filepath.Join(root, ".audit-project"), []byte("source-only numeric entry fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("AUDIT_PROJECT_ROOT", root)
	store := audit.Store{Root: filepath.Join(root, "outputs/runs")}
	code, stdout := receiverCLIR02("scan", "--path", source, "--project", "numeric-cli", "--mode", "audit", "--ai", "off")
	var cli struct {
		ID string `json:"report_id"`
	}
	if (code != 2 && code != 3) || json.Unmarshal(stdout, &cli) != nil || cli.ID == "" {
		t.Fatalf("CLI unexpectedly returned %d", code)
	}
	s := web.New(store, filepath.Join(root, "uploads"))
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	client := &http.Client{Timeout: 10 * time.Second}
	snapshot, err := audit.SnapshotDir(source)
	if err != nil {
		t.Fatal(err)
	}
	files := []map[string]string{}
	for _, f := range snapshot.Manifest.Files {
		files = append(files, map[string]string{"path": f.Path, "text": string(f.Data)})
	}
	raw := receiverWebJSONR02(t, client, server.URL, s.Token, "/api/scans", "POST",
		map[string]interface{}{"files": files, "project": "numeric-web", "version": "v1", "mode": "audit", "ai": "off"})
	var job web.Job
	if json.Unmarshal(raw, &job) != nil || job.ID == "" {
		t.Fatal("invalid Web audit job")
	}
	deadline := time.Now().Add(10 * time.Second)
	for job.State != "READY" && job.State != "FAILED" {
		if time.Now().After(deadline) {
			t.Fatal("Web audit timed out")
		}
		time.Sleep(10 * time.Millisecond)
		raw = receiverWebJSONR02(t, client, server.URL, s.Token, "/api/scans/"+job.ID, "GET", nil)
		if json.Unmarshal(raw, &job) != nil {
			t.Fatal("invalid Web audit job status")
		}
	}
	for _, id := range []string{cli.ID, job.ReportID} {
		r, _, e := store.Load(id)
		if e != nil || r.SourceDigest != snapshot.Digest || r.Quality == nil || r.Quality.SourceExecuted ||
			r.Usage.Requests != 0 || r.Gate != "REVIEW_REQUIRED" {
			t.Fatalf("source-only entry proof missing: %v", e)
		}
		numeric, state := 0, 0
		for _, f := range r.Findings {
			if f.Category == "CM-G05" && f.Origin == "SOURCE_TOOL" {
				numeric++
			}
			if f.Category == "CM-G04" {
				state++
			}
		}
		if numeric != 1 || state != 1 {
			t.Fatalf("compound report lost independent categories: numeric=%d state=%d", numeric, state)
		}
	}
}
