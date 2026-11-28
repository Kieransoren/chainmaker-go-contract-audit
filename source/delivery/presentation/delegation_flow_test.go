package presentation

import (
	"byns/audit/audit"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type delegationLocalTransport struct {
	bad          bool
	conditionBad bool
	calls        int
	inputs [][]byte
	messageBytes []int
}

func (p *delegationLocalTransport) RoundTrip(q *http.Request) (*http.Response, error) {
	p.calls++
	var wire struct {
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
	}
	raw, e := io.ReadAll(q.Body)
	q.Body.Close()
	if e != nil {
		return nil, e
	}
	if e = json.Unmarshal(raw, &wire); e != nil {
		return nil, e
	}
	totalBytes := 0
	for _, message := range wire.Messages { totalBytes += len(message.Content) }
	p.messageBytes = append(p.messageBytes, totalBytes)
	p.inputs = append(p.inputs, []byte(wire.Messages[1].Content))
	var data map[string]json.RawMessage
	if e = json.Unmarshal([]byte(wire.Messages[1].Content), &data); e != nil {
		return nil, e
	}
	content := map[string]interface{}{"findings": []interface{}{}}
	if rawPlan, repair := data["business_field_repair_plan229"]; repair {
		var plan audit.BusinessFieldRepairPlan229
		if e = json.Unmarshal(rawPlan, &plan); e != nil {
			return nil, e
		}
		var digest string
		if e = json.Unmarshal(data["business_field_repair_plan_sha256229"], &digest); e != nil {
			return nil, e
		}
		corrections := []audit.BusinessFieldCorrection229{}
		for _, item := range plan.Items {
			ids := item.CopyExactIdentifiers
			corrections = append(corrections, audit.BusinessFieldCorrection229{CheckID: item.CheckID, OriginalDecisionDigest: item.OriginalDecisionDigest, Disposition: "unresolved", EvidenceIDs: ids.EvidenceIDs, CauseIDs: ids.CauseIDs, RepairActions: ids.RepairActions, Edits: []audit.BusinessFieldEdit229{}})
		}
		content = map[string]interface{}{"source_digest": plan.SourceDigest, "plan_sha256": digest, "corrections": corrections}
	} else if _, discovery := data["rule_candidates"]; !discovery {
		var checks []audit.BusinessCheck
		if e = json.Unmarshal(data["business_checks"], &checks); e != nil {
			return nil, e
		}
		decisions := []audit.BusinessDecision{}
		for _, c := range checks {
			d := audit.BusinessDecision{ID: c.ID, Disposition: "source_consistent", Basis: "源码中标记读写均使用ticket，先拒绝非空旧标记，再执行两次带错误检查的写入。", Preconditions: "正常源调用返回，GetState与PutState返回nil并使用一致的选定状态视图；不证明实际提交、回滚或并发安全。", Suggestion: "保留GetState和两个PutState的错误处理、原始输入和业务返回；补丁未执行。", EvidenceIDs: []string{c.ID}}
			if c.SourceStatus == "DECLARED_GUARD_MISSING" {
				d.Preconditions += "第二次GetState返回空字符串。"
				d.Disposition = "candidate_violation"
				d.Basis = "标记读写跟随body，业务写入键仍为ticket；同一ticket改变body且相关读取为空、SDK错误为nil时，源码未建立同一ticket的拒绝标记。"
				d.Suggestion = "将seen命名空间中的GetState和PutState键改用ticket，保留原业务PutState、非空标记及所有读写错误处理；不声称补丁已验证。"
			}
			for _, cause := range c.Causes {
				d.CauseIDs = append(d.CauseIDs, cause.ID)
				d.RepairActions = append(d.RepairActions, cause.Repair)
			}
			if p.bad {
				d.Preconditions = "PutState返回错误，随后到达成功返回。"
			}
			if p.conditionBad {
				d.Preconditions = "SDK调用正常且GetState与PutState返回nil；视图一致；未验证链上提交。"
			}
			decisions = append(decisions, d)
		}
		content = map[string]interface{}{"decisions": []interface{}{}, "business_decisions": decisions}
	}
	reply := audit.JSON(map[string]interface{}{"choices": []map[string]interface{}{{"finish_reason": "stop", "message": map[string]string{"content": string(audit.JSON(content))}}}, "usage": map[string]int{"prompt_tokens": 10, "completion_tokens": 1}})
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(reply)), Request: q}, nil
}

func TestDelegationActualRunReadingAndStrictValidationChannel(t *testing.T) {
	root := os.Getenv("AUDIT_DELEGATED_SOURCE_FIXTURES")
	if root == "" {
		t.Skip("explicit parsed-only corpus path required")
	}
	for _, tc := range []struct {
		id           string
		bad          bool
		conditionBad bool
	}{{"95bf1d724f08", false, false}, {"87cd11e47707", false, false}, {"95bf1d724f08", true, false}, {"95bf1d724f08", false, true}} {
		name := tc.id
		if tc.bad {
			name += "-bad-advice"
		}
		if tc.conditionBad {
			name += "-bad-replay-condition"
		}
		t.Run(name, func(t *testing.T) {
			transport := &delegationLocalTransport{bad: tc.bad, conditionBad: tc.conditionBad}
			old := http.DefaultTransport
			http.DefaultTransport = transport
			defer func() { http.DefaultTransport = old }()
			config, e := audit.DeepSeekConfig("LOCAL_FAKE_TRANSPORT_ONLY")
			if e != nil {
				t.Fatal(e)
			}
			store := audit.Store{Root: t.TempDir()}
			report, e := audit.Run(context.Background(), store, audit.Request{Project: tc.id, Path: filepath.Join(root, tc.id), Mode: "audit", Model: config})
			if e != nil || report.Quality == nil || len(report.Quality.BusinessChecks) != 1 {
				t.Fatal("run", e)
			}
			c := report.Quality.BusinessChecks[0]
			dir, _ := store.Dir(report.ID)
			before, e := os.ReadFile(filepath.Join(dir, "report.json"))
			if e != nil {
				t.Fatal(e)
			}
			v, e := Ensure(store, report.ID)
			if e != nil {
				t.Fatal(e)
			}
			after, e := os.ReadFile(filepath.Join(dir, "report.json"))
			if e != nil || !bytes.Equal(before, after) {
				t.Fatal("raw report rewritten")
			}
			projected, history := readingProjection(report)
			if projected.Quality == nil || len(projected.Quality.BusinessChecks) != 1 {
				t.Fatal("business source record missing from current view")
			}
			current := strings.SplitN(string(v.Markdown), "\n## 未通过门禁的模型文字 · 诊断历史\n", 2)[0]
			businessHistory := 0
			for _, entry := range history {
				if entry.Path == "quality.business_checks[0]" {
					businessHistory++
				}
			}
			if tc.bad || tc.conditionBad {
				if c.Status != "UNRESOLVED" || report.Quality.Execution != "PARTIAL" || projected.Quality.BusinessChecks[0].Proposal != nil || businessHistory != 1 || strings.Contains(current, c.Proposal.Preconditions) {
					t.Fatal("invalid advice exposed")
				}
			} else {
				if report.Quality.Execution != "COMPLETE" || len(c.Checks) != 0 {
					t.Fatalf("positive source cause misfiled as validation failure: %s %v", report.Quality.Execution, c.Checks)
				}
				p := projected.Quality.BusinessChecks[0].Proposal
				if c.Proposal == nil || p == nil || businessHistory != 0 || p.Basis != c.Proposal.Basis || p.Preconditions != c.Proposal.Preconditions || p.Suggestion != c.Proposal.Suggestion || !strings.Contains(current, c.Proposal.Basis) {
					t.Fatal("valid business prose hidden by reading view")
				}
				if tc.id == "95bf1d724f08" && (len(c.Causes) != 1 || c.Causes[0].Code != "REPLAY_IDENTIFIER_KEY_MISMATCH") {
					t.Fatal("source cause was lost")
				}
			}
			for _, input := range transport.inputs {
				var payload struct { Files []struct { Path string `json:"path"`; Source string `json:"source"` } `json:"files"` }
				if json.Unmarshal(input, &payload) != nil { t.Fatal("request source payload") }
				entries, err := os.ReadDir(filepath.Join(root, tc.id)); if err != nil { t.Fatal(err) }
				wantFiles := map[string]string{}
				for _, entry := range entries { if strings.HasSuffix(entry.Name(), ".go") { raw,err := os.ReadFile(filepath.Join(root,tc.id,entry.Name())); if err != nil { t.Fatal(err) }; wantFiles[entry.Name()] = string(raw) } }
				if len(payload.Files) != len(wantFiles) { t.Fatal("complete Go source count changed") }
				for _, file := range payload.Files { if source,ok := wantFiles[file.Path]; !ok || file.Source != source { t.Fatal("request source changed",file.Path) }; delete(wantFiles,file.Path) }
				if len(wantFiles) != 0 { t.Fatal("complete source missing") }
			}
			t.Logf("COMPLETE_SOURCE_REQUEST_BYTES=%v HTTP_REQUESTS=%d",transport.messageBytes,transport.calls)
			wantCalls := 2
			if trace := report.Quality.BusinessRepair227; trace != nil {
				if !(tc.bad || tc.conditionBad) || trace.CallsAdded < 0 || trace.CallsAdded > 1 {
					t.Fatal("unexpected correction budget", trace.CallsAdded)
				}
				wantCalls += trace.CallsAdded
			}
			if report.Quality.SourceExecuted || report.Quality.FixVerification != "NOT_TESTED" || report.Quality.Semantics != "UNREVIEWED" || report.Gate != "REVIEW_REQUIRED" || transport.calls != wantCalls || len(report.Quality.Calls) != wantCalls {
				t.Fatalf("false execution/approval or unaccounted call: got=%d want=%d", transport.calls, wantCalls)
			}
		})
	}
}
