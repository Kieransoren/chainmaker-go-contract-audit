package main

import (
	"byns/audit/audit"
	"byns/delivery/web"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type receiverEntryTransportR02 struct {
	mu           sync.Mutex
	calls        int
	bad          bool
	conditionBad bool
}

func (p *receiverEntryTransportR02) RoundTrip(q *http.Request) (*http.Response, error) {
	if q.URL.Hostname() != "api.deepseek.com" || q.Method != "POST" {
		return nil, fmt.Errorf("UNEXPECTED_EGRESS_BLOCKED")
	}
	p.mu.Lock()
	p.calls++
	bad := p.bad
	conditionBad := p.conditionBad
	n := p.calls
	p.mu.Unlock()
	if n > 24 {
		return nil, fmt.Errorf("LOCAL_FIXTURE_REQUEST_LIMIT")
	}
	raw, e := io.ReadAll(q.Body)
	q.Body.Close()
	if e != nil {
		return nil, e
	}
	var wire struct {
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
	}
	if e = json.Unmarshal(raw, &wire); e != nil {
		return nil, e
	}
	if len(wire.Messages) < 2 {
		return nil, fmt.Errorf("missing user data")
	}
	var data map[string]json.RawMessage
	if e = json.Unmarshal([]byte(wire.Messages[1].Content), &data); e != nil {
		return nil, e
	}
	content := map[string]interface{}{"findings": []interface{}{}}
	if blob, repair := data["business_field_repair_plan229"]; repair {
		var plan audit.BusinessFieldRepairPlan229
		if e = json.Unmarshal(blob, &plan); e != nil {
			return nil, e
		}
		var digest string
		json.Unmarshal(data["business_field_repair_plan_sha256229"], &digest)
		corrections := []audit.BusinessFieldCorrection229{}
		for _, item := range plan.Items {
			ids := item.CopyExactIdentifiers
			corrections = append(corrections, audit.BusinessFieldCorrection229{CheckID: item.CheckID, OriginalDecisionDigest: item.OriginalDecisionDigest, Disposition: "unresolved", EvidenceIDs: ids.EvidenceIDs, CauseIDs: ids.CauseIDs, RepairActions: ids.RepairActions, Edits: []audit.BusinessFieldEdit229{}})
		}
		content = map[string]interface{}{"source_digest": plan.SourceDigest, "plan_sha256": digest, "corrections": corrections}
	} else if _, discovery := data["rule_candidates"]; !discovery {
		var cs []audit.BusinessCheck
		if e = json.Unmarshal(data["business_checks"], &cs); e != nil {
			return nil, e
		}
		ds := []audit.BusinessDecision{}
		for _, c := range cs {
			if c.ReceiverR02 == nil {
				return nil, fmt.Errorf("receiver proof not transmitted")
			}
			d := audit.BusinessDecision{ID: c.ID, Disposition: "source_consistent", EvidenceIDs: []string{c.ID}, CauseIDs: []string{}, RepairActions: []string{}, Basis: "源码读取标记后先拒绝重复，再进行两次已检查错误的写入；只符合显式审计策略的有界源码形状。", Preconditions: "GetArgs及各调用正常返回；GetState返回空字符串且错误为nil；两次PutState错误均为nil，然后到达源码Success。未观察实际SDK应用、提交或并发安全。", Suggestion: "保留原输入守卫、GetState与PutState的全部错误检查和立即返回、原命名空间及载荷返回；不声称补丁已测试。"}
			if c.SourceStatus == "DECLARED_GUARD_MISSING" {
				d.Disposition = "candidate_violation"
				d.Basis = "显式审计策略要求非空标记；原非空ticket守卫仍通过，但允许的空载荷经纯辅助函数得到空标记，不能建立判重。仅为条件源码反例。"
				d.Preconditions += "ticket为非空的ticket，value为空；第一次两写在一致选定抽象视图中按模型应用，第二次GetState仍返回空标记且错误为nil，两写仍正常返回nil；不代表真实链重复成功。"
				d.Suggestion = `将原空标记值替换为非空常量：sdk.Instance.PutState("seen",ticket,"done")；保留原输入守卫、载荷与返回、全部GetState和两次PutState错误检查和立即返回；补丁未执行。`
				d.ReceiverPlanR02 = &audit.ReceiverRepairPlanR02{ProofID: c.ReceiverR02.ID, Namespace: c.Requirement.Namespace, ReadKey: c.ReceiverR02.IdentifierLocal, WriteKey: c.ReceiverR02.IdentifierLocal, Marker: `"done"`, PreserveErrors: true, PreserveGuards: true, PreserveBusiness: true, PreserveDomain: true}
			}
			if c.ConditionsR03 == nil {
				return nil, fmt.Errorf("condition contract missing")
			}
			d.Preconditions = c.ConditionsR03.Preconditions
			d.ReceiverExplanationR03 = &audit.ReceiverExplanationR03{ProofID: c.ConditionsR03.ProofID, ContractID: c.ConditionsR03.ID, ClaimKind: c.ConditionsR03.ClaimKind}
			for _, cause := range c.Causes {
				d.CauseIDs = append(d.CauseIDs, cause.ID)
				d.RepairActions = append(d.RepairActions, cause.Repair)
			}
			if bad {
				d.Suggestion = `BAD_RECEIVER_TEXT 将标记改为 sdk.Instance.PutState("seen",value,"")，保留错误处理。`
			}
			if conditionBad {
				d.Preconditions = "BAD_RECEIVER_TEXT 仅首次调用GetState/PutState返回nil错误。"
			}
			ds = append(ds, d)
		}
		content = map[string]interface{}{"decisions": []interface{}{}, "business_decisions": ds}
	}
	reply := audit.JSON(map[string]interface{}{"choices": []map[string]interface{}{{"finish_reason": "stop", "message": map[string]string{"content": string(audit.JSON(content))}}}, "usage": map[string]int{"prompt_tokens": 10, "completion_tokens": 1}})
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(reply)), Request: q}, nil
}
func receiverCLIR02(args ...string) (int, []byte) {
	previousArgs, previousOut := os.Args, os.Stdout
	defer func() { os.Args = previousArgs; os.Stdout = previousOut }()
	f, e := os.CreateTemp("", "receiver-stdout-")
	if e != nil {
		panic(e)
	}
	defer os.Remove(f.Name())
	os.Args = append([]string{"audit"}, args...)
	os.Stdout = f
	code := run()
	os.Stdout = previousOut
	f.Seek(0, 0)
	raw, _ := io.ReadAll(f)
	f.Close()
	return code, raw
}
func receiverWebJSONR02(t *testing.T, client *http.Client, server, token, path, method string, v interface{}) []byte {
	t.Helper()
	var body io.Reader
	if v != nil {
		body = bytes.NewReader(audit.JSON(v))
	}
	q, e := http.NewRequest(method, server+path, body)
	if e != nil {
		t.Fatal(e)
	}
	q.Header.Set("X-Audit-Token", token)
	q.Header.Set("Content-Type", "application/json")
	resp, e := client.Do(q)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	raw, e := io.ReadAll(resp.Body)
	if e != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		t.Fatalf("HTTP %d %v %s", resp.StatusCode, e, raw)
	}
	return raw
}
func TestReceiverReplayEntryR02CLIAndWeb(t *testing.T) {
	corpus := os.Getenv("RECEIVER_ENTRY_CORPUS")
	if corpus == "" {
		t.Skip("explicit parsed-only corpus path required")
	}
	out := os.Getenv("RECEIVER_ENTRY_ARTIFACTS")
	if out == "" {
		t.Fatal("artifact path required")
	}
	if e := os.MkdirAll(out, 0700); e != nil {
		t.Fatal(e)
	}
	project := t.TempDir()
	os.WriteFile(filepath.Join(project, ".audit-project"), []byte("owned receiver protocol test"), 0600)
	t.Setenv("AUDIT_PROJECT_ROOT", project)
	t.Setenv("AUDIT_DEEPSEEK_KEY", "LOCAL_FAKE_TRANSPORT_ONLY")
	tr := &receiverEntryTransportR02{}
	previous := http.DefaultTransport
	http.DefaultTransport = tr
	defer func() { http.DefaultTransport = previous }()
	store := audit.Store{Root: filepath.Join(project, "outputs/runs")}
	s := web.New(store, filepath.Join(project, "work/uploads"))
	if e := s.EnableDeepSeek("LOCAL_FAKE_TRANSPORT_ONLY"); e != nil {
		t.Fatal(e)
	}
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 10 * time.Second}
	rows := []map[string]interface{}{}
	sourceDigests := map[string]string{}
	check := func(entry, id string, bad bool, summary map[string]interface{}) {
		reportID := summary["report_id"].(string)
		r, raw, e := store.Load(reportID)
		if e != nil {
			t.Fatal(e)
		}
		if len(r.Quality.BusinessChecks) != 1 {
			t.Fatal("business record missing")
		}
		c := r.Quality.BusinessChecks[0]
		if c.ReceiverR02 == nil || c.ConditionsR03 == nil || c.Proposal == nil || c.Proposal.ReceiverExplanationR03 == nil || r.Quality.SourceExecuted || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Gate != "REVIEW_REQUIRED" {
			t.Fatal("false execution or lost proof")
		}
		before := audit.Hash(raw)
		reading := receiverWebJSONR02(t, client, server.URL, s.Token, "/api/reports/"+reportID+"/reading-data", "GET", nil)
		if len(reading) == 0 {
			t.Fatal("missing shared reading API")
		}
		code, md := receiverCLIR02("report", "--id", reportID, "--format", "markdown")
		if code != 0 {
			t.Fatal("CLI reading failed", string(md))
		}
		current := strings.SplitN(string(md), "\n## 未通过门禁的模型文字 · 诊断历史\n", 2)[0]
		if bad {
			if c.Status != "UNRESOLVED" || r.Quality.Execution != "PARTIAL" || !bytes.Contains(raw, []byte("BAD_RECEIVER_TEXT")) || strings.Contains(current, "BAD_RECEIVER_TEXT") {
				t.Fatal("bad advice not quarantined", string(raw))
			}
		} else {
			if r.Quality.Execution != "COMPLETE" || c.Proposal == nil || !strings.Contains(current, c.Proposal.Basis) {
				t.Fatal("valid bound proposal missing", string(raw))
			}
			if c.SourceStatus == "DECLARED_GUARD_MISSING" && c.Proposal.ReceiverPlanR02 == nil {
				t.Fatal("repair plan not saved")
			}
		}
		_, after, e := store.Load(reportID)
		if e != nil || audit.Hash(after) != before {
			t.Fatal("raw model report rewritten by reading")
		}
		if old := sourceDigests[id]; old != "" && old != r.SourceDigest {
			t.Fatal("CLI/Web changed source snapshot")
		}
		sourceDigests[id] = r.SourceDigest
		name := entry + "-" + id
		if bad {
			name += "-bad"
		}
		os.WriteFile(filepath.Join(out, name+"-report.json"), raw, 0600)
		os.WriteFile(filepath.Join(out, name+"-reading.md"), md, 0600)
		os.WriteFile(filepath.Join(out, name+"-reading-data.json"), reading, 0600)
		rows = append(rows, map[string]interface{}{"entry": entry, "case_id": id, "negative_prose_control": bad, "report_id": r.ID, "source_digest": r.SourceDigest, "report_sha256": before, "execution": r.Quality.Execution, "source_status": c.SourceStatus, "status": c.Status, "proof_id": c.ReceiverR02.ID, "condition_contract_id": c.ConditionsR03.ID, "condition_claim_kind": c.ConditionsR03.ClaimKind, "raw_unchanged": true, "semantics": r.Quality.Semantics, "fix_verification": r.Quality.FixVerification, "scripted_fixture_not_model_accuracy": true})
	}
	for _, id := range []string{"6d86b5b150c1", "01883934bf77"} {
		code, raw := receiverCLIR02("scan", "--path", filepath.Join(corpus, id), "--project", id, "--mode", "audit", "--ai", "deepseek")
		if code != 3 {
			t.Fatal("CLI review-required exit expected", code, string(raw))
		}
		var summary map[string]interface{}
		if e := json.Unmarshal(raw, &summary); e != nil {
			t.Fatal(e, string(raw))
		}
		check("cli", id, false, summary)
	}
	for _, tc := range []struct {
		id         string
		bad        bool
		conditions bool
	}{{"6d86b5b150c1", false, false}, {"01883934bf77", false, false}, {"6d86b5b150c1", true, false}, {"6d86b5b150c1", false, true}} {
		tr.mu.Lock()
		tr.bad = tc.bad
		tr.conditionBad = tc.conditions
		tr.mu.Unlock()
		files := []map[string]string{}
		entries, e := os.ReadDir(filepath.Join(corpus, tc.id))
		if e != nil {
			t.Fatal(e)
		}
		for _, en := range entries {
			data, e := os.ReadFile(filepath.Join(corpus, tc.id, en.Name()))
			if e != nil {
				t.Fatal(e)
			}
			files = append(files, map[string]string{"path": en.Name(), "text": string(data)})
		}
		accepted := receiverWebJSONR02(t, client, server.URL, s.Token, "/api/scans", "POST", map[string]interface{}{"project": tc.id, "version": "v1", "mode": "audit", "ai": "deepseek", "files": files})
		var start web.Job
		if e = json.Unmarshal(accepted, &start); e != nil {
			t.Fatal(e)
		}
		deadline := time.Now().Add(10 * time.Second)
		var job web.Job
		for {
			blob := receiverWebJSONR02(t, client, server.URL, s.Token, "/api/scans/"+start.ID, "GET", nil)
			if e = json.Unmarshal(blob, &job); e != nil {
				t.Fatal(e)
			}
			if job.State == "READY" || job.State == "FAILED" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("owned local job observation timed out", string(blob))
			}
			time.Sleep(10 * time.Millisecond)
		}
		if job.ReportID == "" {
			t.Fatal("Web report missing", job)
		}
		entry := "web"
		if tc.conditions {
			entry = "web-conditions"
		}
		check(entry, tc.id, tc.bad || tc.conditions, map[string]interface{}{"report_id": job.ReportID})
	}
	tr.mu.Lock()
	calls := tr.calls
	tr.mu.Unlock()
	if calls != 13 || len(rows) != 6 {
		t.Fatal("unaccounted fixture request", calls)
	}
	result := map[string]interface{}{"status": "CLI_WEB_RECEIVER_PROTOCOL_FIXTURE_PASSED", "rows": rows, "local_intercepted_model_requests": calls, "external_provider_requests": 0, "target_or_patch_executions": 0, "real_chain_operations": 0, "model_accuracy_measured": false, "actual_cli_run_and_web_handler": true}
	if e := os.WriteFile(filepath.Join(out, "complete.json"), audit.JSON(result), 0600); e != nil {
		t.Fatal(e)
	}
}
