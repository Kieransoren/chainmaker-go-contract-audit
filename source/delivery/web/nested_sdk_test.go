package web

import (
	"byns/audit/audit"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNestedSDKWebFullWorkflowAndSourcePanel(t *testing.T) {
	root := os.Getenv("AUDIT_NESTED_SOURCE_FIXTURES")
	if root == "" {
		t.Skip("archived SDK replay requires AUDIT_NESTED_SOURCE_FIXTURES")
	}
	for _, id := range []string{"7522a6425ac0", "0ae7bb687c58", "4b03b0f6ab1b", "28f26a5baf8b"} {
		t.Run(id, func(t *testing.T) {
			var calls int32
			model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&calls, 1)
				var request struct {
					Messages []struct {
						Content string `json:"content"`
					} `json:"messages"`
				}
				if e := json.NewDecoder(r.Body).Decode(&request); e != nil || len(request.Messages) != 2 {
					t.Error("bad request")
					http.Error(w, "bad", 500)
					return
				}
				var data map[string]json.RawMessage
				if e := json.Unmarshal([]byte(request.Messages[1].Content), &data); e != nil {
					t.Error(e)
					return
				}
				if len(request.Messages[0].Content)+len(request.Messages[1].Content) > 48000 {
					t.Error("oversize request")
				}
				var content interface{} = map[string]interface{}{"findings": []interface{}{}}
				if _, ok := data["candidates"]; ok {
					var checks []audit.BusinessCheck
					json.Unmarshal(data["business_checks"], &checks)
					var candidates []struct {
						ID string `json:"candidate_id"`
					}
					json.Unmarshal(data["candidates"], &candidates)
					ds := []audit.ReviewDecision{}
					for _, c := range candidates {
						ds = append(ds, audit.ReviewDecision{ID: c.ID, Disposition: "unresolved", Basis: "本机脚本未对完整解释与建议进行人工复核，保留候选。"})
					}
					bs := []audit.BusinessDecision{}
					for _, c := range checks {
						d := audit.BusinessDecision{ID: c.ID, Disposition: "source_consistent", Basis: "有界源码标记键对应ticket，在非空标记读取后拒绝重复。", Preconditions: "正常源码调用返回，GetState和PutState返回nil；使用一致的选定状态视图，不证明链提交或回滚。", Suggestion: "保留原始业务值和GetState/PutState已有错误处理，补丁未执行。", EvidenceIDs: []string{c.ID}}
						if c.SourceStatus == "DECLARED_GUARD_MISSING" {
							d.Disposition = "candidate_violation"
							d.Basis = "源码标记键跟随body而非声明ticket，未建立相同标识的拒绝。"
							d.Preconditions += "第二次GetState返回空字符串。"
							d.Suggestion = "将标记GetState/PutState键绑定ticket，保留业务值、非空标记和错误处理，补丁未执行。"
						}
						for _, cause := range c.Causes {
							d.CauseIDs = append(d.CauseIDs, cause.ID)
							d.RepairActions = append(d.RepairActions, cause.Repair)
						}
						bs = append(bs, d)
					}
					content = audit.ReviewOutput{Decisions: ds, BusinessDecisions: bs}
				}
				json.NewEncoder(w).Encode(map[string]interface{}{"choices": []interface{}{map[string]interface{}{"message": map[string]string{"content": string(audit.JSON(content))}, "finish_reason": "stop"}}, "usage": map[string]int{"prompt_tokens": 1, "completion_tokens": 1}})
			}))
			defer model.Close()
			storeRoot := filepath.Join(t.TempDir(), "runs")
			if out := os.Getenv("AUDIT_NESTED_WEB_OUTPUT"); out != "" {
				storeRoot = filepath.Join(out, id, "outputs", "runs")
			}
			s := New(audit.Store{Root: storeRoot}, t.TempDir())
			s.DeepSeekModel = audit.ModelConfig{Kind: "live", AllowLive: true, Endpoint: model.URL, Model: "local-scripted-web", Key: "inert-local-key", PriceSource: "Local fixture; placeholder tokens only"}
			request := func(method, path, body string, authorized bool) *httptest.ResponseRecorder {
				q := httptest.NewRequest(method, path, strings.NewReader(body))
				q.Host = "localhost:8080"
				if authorized {
					q.Header.Set("X-Audit-Token", s.Token)
				}
				w := httptest.NewRecorder()
				s.Handler().ServeHTTP(w, q)
				return w
			}
			files := []map[string]string{}
			entries, e := os.ReadDir(filepath.Join(root, id))
			if e != nil {
				t.Fatal(e)
			}
			for _, entry := range entries {
				if entry.IsDir() {
					t.Fatal("unexpected fixture directory")
				}
				raw, e := os.ReadFile(filepath.Join(root, id, entry.Name()))
				if e != nil {
					t.Fatal(e)
				}
				files = append(files, map[string]string{"path": entry.Name(), "text": string(raw)})
			}
			w := request("POST", "/api/scans", string(audit.JSON(map[string]interface{}{"project": id, "ai": "deepseek", "files": files})), true)
			if w.Code != 202 {
				t.Fatal(w.Code, w.Body.String())
			}
			var job Job
			json.Unmarshal(w.Body.Bytes(), &job)
			for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
				w = request("GET", "/api/scans/"+job.ID, "", true)
				json.Unmarshal(w.Body.Bytes(), &job)
				if job.State == "READY" || job.State == "FAILED" {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if job.State != "READY" {
				t.Fatal(job)
			}
			report, original, e := s.Store.Load(job.ReportID)
			if e != nil {
				t.Fatal(e)
			}
			if report.Gate != "REVIEW_REQUIRED" || atomic.LoadInt32(&calls) != 2 || report.Quality.SourceExecuted {
				t.Fatal("wrong workflow", report.Gate, calls)
			}
			endpoint := "/api/reports/" + job.ReportID + "/sdk-bindings"
			if request("GET", endpoint, "", false).Code != 403 {
				t.Fatal("unauthenticated evidence exposed")
			}
			w = request("GET", endpoint, "", true)
			var views audit.DelegationViews
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &views) != nil || len(views.Bindings) != 1 || views.Bindings[0].Status != "SOURCE_RECHECKED_REVIEW_REQUIRED" {
				t.Fatal(w.Code, w.Body.String())
			}
			if views.ReportID != report.ID || views.SourceDigest != report.SourceDigest || len(views.Bindings[0].Proof.Operations) != 3 {
				t.Fatal("view binding")
			}
			if out := os.Getenv("AUDIT_NESTED_WEB_OUTPUT"); out != "" {
				if e := os.WriteFile(filepath.Join(out, id, "sdk-bindings.json"), w.Body.Bytes(), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if id == "4b03b0f6ab1b" {
				if report.Quality.Execution != "PARTIAL" || views.Bindings[0].Proof.Operations[1].DiscardFunction != "storeBody" {
					t.Fatal("lost discarded-error boundary")
				}
			}
			_, after, e := s.Store.Load(job.ReportID)
			if e != nil || string(after) != string(original) {
				t.Fatal("view altered raw report")
			}
			page := request("GET", "/", "", false).Body.String()
			if !strings.Contains(page, "renderSDKBindings") || !strings.Contains(page, "跨函数状态调用与错误传播") || strings.Contains(page, "inert-local-key") {
				t.Fatal("panel absent or credential leak")
			}
		})
	}
}
