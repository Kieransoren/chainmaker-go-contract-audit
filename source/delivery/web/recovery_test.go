package web

import (
	"byns/audit/audit"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRecoveryWebCreateAndResume(t *testing.T) {
	var calls int32
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		json.NewEncoder(w).Encode(map[string]interface{}{"choices": []interface{}{map[string]interface{}{"message": map[string]string{"content": `{"findings":[]}`}, "finish_reason": "stop"}}, "usage": map[string]int{"prompt_tokens": 100, "completion_tokens": 5}})
	}))
	defer model.Close()
	s := New(audit.Store{Root: filepath.Join(t.TempDir(), "runs")}, t.TempDir())
	s.DeepSeekModel = audit.ModelConfig{Kind: "live", AllowLive: true, Endpoint: model.URL, Model: "local-recovery-script", Key: "inert-key", PriceSource: "local scripted zero cost"}
	request := func(method, path, body string, authorized bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "localhost:8080"
		if authorized {
			r.Header.Set("X-Audit-Token", s.Token)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	id := audit.NewID()
	input := map[string]interface{}{"project": "recovery web", "version": "v1", "mode": "audit", "ai": "deepseek", "checkpoint_id": id, "files": []map[string]string{{"path": "main.go", "text": "package p\nfunc f()string{return \"value\"}\n"}}}
	if w := request("POST", "/api/scans", string(audit.JSON(input)), false); w.Code != 403 {
		t.Fatal("unauthenticated checkpoint mutation", w.Code)
	}
	var reports []audit.Report
	for _, resume := range []bool{false, true} {
		input["resume_checkpoint"] = resume
		w := request("POST", "/api/scans", string(audit.JSON(input)), true)
		if w.Code != 202 {
			t.Fatal(w.Code, w.Body.String())
		}
		var job Job
		if json.Unmarshal(w.Body.Bytes(), &job) != nil {
			t.Fatal("job JSON")
		}
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
			w = request("GET", "/api/scans/"+job.ID, "", true)
			if json.Unmarshal(w.Body.Bytes(), &job) != nil {
				t.Fatal("poll JSON")
			}
			if job.State == "READY" || job.State == "FAILED" {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if job.State != "READY" {
			t.Fatal(job)
		}
		r, _, e := s.Store.Load(job.ReportID)
		if e != nil {
			t.Fatal(e)
		}
		reports = append(reports, r)
	}
	if atomic.LoadInt32(&calls) != 1 || reports[0].Usage.Requests != 1 || reports[1].Usage.Requests != 0 || reports[1].Quality.Recovery.ReplayedCalls != 1 {
		t.Fatal("Web duplicated paid request", calls)
	}
	if reports[1].Gate != reports[0].Gate || reports[1].Quality.Semantics != "UNREVIEWED" {
		t.Fatal("Web recovery weakened quality gate")
	}
	input["checkpoint_id"] = "../escape"
	if w := request("POST", "/api/scans", string(audit.JSON(input)), true); w.Code != 400 {
		t.Fatal("invalid recovery accepted", w.Code)
	}
	input["checkpoint_id"] = ""
	input["resume_checkpoint"] = true
	if w := request("POST", "/api/scans", string(audit.JSON(input)), true); w.Code != 400 {
		t.Fatal("resume without ID")
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatal("rejected API performed model request")
	}
}
