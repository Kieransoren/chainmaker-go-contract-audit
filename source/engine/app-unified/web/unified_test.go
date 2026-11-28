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

func TestOneScanAPIRunsFullQualityWorkflowAndPreservesRejectedReview(t *testing.T) {
	for _, invalid := range []bool{false, true} {
		t.Run(map[bool]string{false: "withdraw", true: "duplicate_review"}[invalid], func(t *testing.T) {
			var calls int32
			model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&calls, 1)
				var q struct{ Messages []struct{ Content string } }
				if json.NewDecoder(r.Body).Decode(&q) != nil || len(q.Messages) != 2 {
					t.Error("invalid request")
					return
				}
				if strings.Contains(q.Messages[1].Content, "secret-host-only") || strings.Contains(q.Messages[1].Content, "expected_categories") {
					t.Error("private data sent")
				}
				content := `{"findings":[]}`
				if strings.HasPrefix(q.Messages[0].Content, "Review ") {
					d := map[string]string{"candidate_id": "candidate-0001", "disposition": "withdraw", "basis": "time only enters local logging"}
					decisions := []interface{}{d}
					if invalid {
						decisions = append(decisions, d)
					}
					content = string(audit.JSON(map[string]interface{}{"decisions": decisions}))
				}
				json.NewEncoder(w).Encode(map[string]interface{}{"choices": []interface{}{map[string]interface{}{"message": map[string]string{"content": content}, "finish_reason": "stop"}}, "usage": map[string]int{"prompt_tokens": 10, "completion_tokens": 10}})
			}))
			defer model.Close()
			s := New(audit.Store{Root: filepath.Join(t.TempDir(), "runs")}, t.TempDir())
			s.DeepSeekModel = audit.ModelConfig{Kind: "live", AllowLive: true, Endpoint: model.URL, Model: "unit", Key: "secret-host-only", ProviderLabel: "unit-local-http", PriceSource: "unit free endpoint"}
			if cap(s.slots) != 4 || cap(s.chainSlot) != 1 {
				t.Fatal("resource capacities changed")
			}
			request := func(method, path, body string) *httptest.ResponseRecorder {
				q := httptest.NewRequest(method, path, strings.NewReader(body))
				q.Host = "localhost:8080"
				q.Header.Set("X-Audit-Token", s.Token)
				w := httptest.NewRecorder()
				s.Handler().ServeHTTP(w, q)
				return w
			}
			w := request("POST", "/api/scans", `{"project":"single-entry","ai":"deepseek","files":[{"path":"main.go","text":"package p\nimport (\"log\";\"time\")\nfunc f(){log.Print(time.Now())}\n"}]}`)
			if w.Code != 202 {
				t.Fatal(w.Code, w.Body.String())
			}
			var job Job
			if json.Unmarshal(w.Body.Bytes(), &job) != nil {
				t.Fatal("job missing")
			}
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				w = request("GET", "/api/scans/"+job.ID, "")
				json.Unmarshal(w.Body.Bytes(), &job)
				if job.State == "READY" || job.State == "FAILED" {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if job.State != "READY" {
				t.Fatal(job)
			}
			w = request("GET", "/api/reports/"+job.ReportID, "")
			var report audit.Report
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &report) != nil || report.Quality == nil || atomic.LoadInt32(&calls) != 2 {
				t.Fatal("full workflow did not run", w.Code, job, atomic.LoadInt32(&calls))
			}
			if strings.Contains(w.Body.String(), "secret-host-only") || report.Gate != "REVIEW_REQUIRED" {
				t.Fatal("secret leak or inflated approval")
			}
			if invalid {
				if report.Quality.Execution != "PARTIAL" || len(report.Findings) != 1 {
					t.Fatal("invalid review suppressed risk")
				}
			} else {
				if report.Quality.Execution != "COMPLETE" || len(report.Findings) != 0 || len(report.Quality.Candidates) != 1 || report.Quality.Candidates[0].Disposition != "withdraw" {
					t.Fatal("withdraw trace lost")
				}
			}
		})
	}
}

func TestDefaultOfflineScanUsesUnifiedCallerToolsWithoutModelOrCodeExecution(t *testing.T) {
	var calls int32
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&calls, 1); w.WriteHeader(500) }))
	defer model.Close()
	s := New(audit.Store{Root: filepath.Join(t.TempDir(), "runs")}, t.TempDir())
	s.DeepSeekModel = audit.ModelConfig{Kind: "live", AllowLive: true, Endpoint: model.URL, Model: "unit", Key: "unit-only", ProviderLabel: "unit-local-http"}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		q := httptest.NewRequest(method, path, strings.NewReader(body))
		q.Host = "localhost:8080"
		q.Header.Set("X-Audit-Token", s.Token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, q)
		return w
	}
	source := `package p;import("fmt";"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk");func authorize()error{pk,e:=sdk.Instance.GetSenderPk();if e!=nil{return e};org,e:=sdk.Instance.GetSenderOrgId();if e!=nil{return e};if pk!="owner" && org!="org"{return fmt.Errorf("no")};return nil};func record(){panic("must not execute")}`
	policy := `{"protected_methods":{"record":"authorize"},"caller_requirements":{"record":{"public_key":"owner","organization":"org","match":"all"}}}`
	body := audit.JSON(map[string]interface{}{"project": "offline unified", "ai": "off", "files": []map[string]string{{"path": "main.go", "text": source}, {"path": "audit-policy.json", "text": policy}, {"path": "go.mod", "text": "module test\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n"}}})
	w := request("POST", "/api/scans", string(body))
	var job Job
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &job) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		w = request("GET", "/api/scans/"+job.ID, "")
		json.Unmarshal(w.Body.Bytes(), &job)
		if job.State == "READY" || job.State == "FAILED" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if job.State != "READY" {
		t.Fatal(job)
	}
	w = request("GET", "/api/reports/"+job.ReportID, "")
	var report audit.Report
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &report) != nil || report.Mode != "audit" || report.Quality == nil {
		t.Fatal(w.Code, w.Body.String())
	}
	if report.Quality.Execution != "RULES_ONLY" || report.Quality.SourceExecuted || report.Usage.Requests != 0 || atomic.LoadInt32(&calls) != 0 || report.Gate != "REVIEW_REQUIRED" {
		t.Fatal("offline scope changed", report)
	}
	if len(report.Quality.CallerChecks) != 1 || report.Quality.CallerChecks[0].Status != "UNAUTHORIZED_EQUALITY_CLASS_ACCEPTED" {
		t.Fatal("caller tool missing", report.Quality)
	}
}
