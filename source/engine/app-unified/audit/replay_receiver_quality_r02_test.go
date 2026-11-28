package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeReceiverTestFileR02(p string, data []byte) error {
	if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		return e
	}
	return os.WriteFile(p, data, 0600)
}

func receiverDecisionR02(c BusinessCheck) BusinessDecision {
	d := BusinessDecision{ID: c.ID, Disposition: "source_consistent", EvidenceIDs: []string{c.ID}, CauseIDs: []string{}, RepairActions: []string{}, Basis: "标记读取后先拒绝重复，再进行两次已检查错误的写入；只符合显式审计策略的有界源码形状，不证明完整防重放安全。", Preconditions: "GetArgs及各调用正常返回；GetState返回空字符串且错误为nil；两次PutState错误均为nil，然后到达源码Success。未观察实际SDK应用、提交或并发安全。", Suggestion: "保留原输入守卫、GetState与PutState的所有错误检查和立即返回、原命名空间及载荷返回；不声称补丁已测试。"}
	if c.SourceStatus != "DECLARED_GUARD_MISSING" {
		return receiverFixtureConditionsR03(c, d)
	}
	d.Disposition = "candidate_violation"
	d.Basis = "显式审计策略要求非空标记；原非空ticket守卫仍通过，但允许的空载荷经纯辅助函数得到空标记，不能建立判重。仅为条件源码反例。"
	d.Preconditions += "ticket为非空的ticket，value为空；第一次两写在一致选定抽象视图中按模型应用，第二次GetState仍返回空标记且错误为nil，两写仍正常返回nil；不代表真实链重复成功。"
	d.Suggestion = `将原空标记值替换为非空常量：sdk.Instance.PutState("seen",ticket,"done")；保留原输入守卫、载荷与返回、全部GetState和两次PutState错误检查和立即返回；补丁未执行。`
	p := c.ReceiverR02
	key := p.IdentifierLocal
	marker := `"done"`
	if p.Marker.Kind == "literal" && p.Marker.Literal != "" {
		marker = string(mustReceiverJSONR02(p.Marker.Literal))
	}
	d.ReceiverPlanR02 = &ReceiverRepairPlanR02{ProofID: p.ID, Namespace: c.Requirement.Namespace, ReadKey: key, WriteKey: key, Marker: marker, PreserveErrors: true, PreserveGuards: true, PreserveBusiness: true, PreserveDomain: true}
	if p.ReadKey != p.Identifier || p.WriteKey != p.Identifier {
		d.Basis = "显式策略按TrimSpace统一逻辑标识，业务记录用归一化id，但标记仍用原始ticket，读写键未按同一逻辑标识绑定；只为工具给定条件源码反例。"
		d.Suggestion = "把原标记GetState读取和PutState写入键统一为已绑定的id，保留原非空常量标记、输入守卫、载荷返回及全部SDK错误检查和立即返回；补丁未执行。"
	}
	for _, x := range c.Causes {
		d.CauseIDs = append(d.CauseIDs, x.ID)
		if !containsReceiverStringR02(d.RepairActions, x.Repair) {
			d.RepairActions = append(d.RepairActions, x.Repair)
		}
	}
	return receiverFixtureConditionsR03(c, d)
}
func mustReceiverJSONR02(v interface{}) []byte {
	b, e := json.Marshal(v)
	if e != nil {
		panic(e)
	}
	return b
}
func containsReceiverStringR02(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
func receiverCurrentR02(t *testing.T, src, norm string) Snapshot {
	return currentSnapshot207(t, receiverSnapshotR01(t, src, norm))
}
func receiverCheckR02(t *testing.T, s Snapshot) BusinessCheck {
	t.Helper()
	cs := checkReplayRequirements(s)
	if len(cs) != 1 || cs[0].ReceiverR02 == nil || !receiverBusinessCanonicalR02(s, cs[0]) {
		t.Fatal("receiver source not bound", string(JSON(cs)))
	}
	return cs[0]
}
func TestReceiverReplayR02BusinessChecksAndPlans(t *testing.T) {
	for _, tc := range []struct{ name, src, norm, want string }{
		{"empty_payload", receiverSourceR01, "", "CANDIDATE_VIOLATION_REVIEW_REQUIRED"},
		{"constant", strings.Replace(receiverSourceR01, `return strings.TrimSpace(value)`, `return "recorded"`, 1), "", "SOURCE_CONSISTENT_REVIEW_REQUIRED"},
		{"normalized", receiverNormalizedSourceR01(), `,"identifier_normalization":"trim_space"`, "SOURCE_CONSISTENT_REVIEW_REQUIRED"},
		{"raw_marker", strings.Replace(receiverNormalizedSourceR01(), `marker:=id`, `marker:=ticket`, 1), `,"identifier_normalization":"trim_space"`, "CANDIDATE_VIOLATION_REVIEW_REQUIRED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := receiverCurrentR02(t, tc.src, tc.norm)
			c := receiverCheckR02(t, s)
			out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{receiverDecisionR02(c)}, sdkReference(s))
			if e != nil || out[0].Status != tc.want {
				t.Fatal(e, string(JSON(out)))
			}
		})
	}
}
func TestReceiverReplayR02MalformedPlansRemainUnresolved(t *testing.T) {
	for _, mode := range []string{"missing", "foreign_proof", "namespace", "read_key", "write_key", "unknown_local", "empty_marker", "payload_marker", "remove_errors", "remove_guards", "restrict_domain"} {
		t.Run(mode, func(t *testing.T) {
			s := receiverCurrentR02(t, receiverSourceR01, "")
			c := receiverCheckR02(t, s)
			d := receiverDecisionR02(c)
			switch mode {
			case "missing":
				d.ReceiverPlanR02 = nil
			case "foreign_proof":
				d.ReceiverPlanR02.ProofID = "rr_foreign"
			case "namespace":
				d.ReceiverPlanR02.Namespace = "other"
			case "read_key":
				d.ReceiverPlanR02.ReadKey = "value"
			case "write_key":
				d.ReceiverPlanR02.WriteKey = "value"
			case "unknown_local":
				d.ReceiverPlanR02.ReadKey = "foreign"
			case "empty_marker":
				d.ReceiverPlanR02.Marker = `""`
			case "payload_marker":
				d.ReceiverPlanR02.Marker = "markerValue(value)"
			case "remove_errors":
				d.ReceiverPlanR02.PreserveErrors = false
			case "remove_guards":
				d.ReceiverPlanR02.PreserveGuards = false
			case "restrict_domain":
				d.ReceiverPlanR02.PreserveDomain = false
			}
			out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
			if e == nil || out[0].Status != "UNRESOLVED" {
				t.Fatal("invalid plan approved", string(JSON(out)))
			}
		})
	}
}
func TestReceiverReplayR02WrongProseCodeStillRejected(t *testing.T) {
	s := receiverCurrentR02(t, receiverSourceR01, "")
	c := receiverCheckR02(t, s)
	d := receiverDecisionR02(c)
	d.Suggestion = strings.Replace(d.Suggestion, `PutState("seen",ticket,"done")`, `PutState("seen",value,"")`, 1)
	out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
	if e == nil || out[0].Status != "UNRESOLVED" {
		t.Fatal("typed plan bypassed original prose expression gate", string(JSON(out)))
	}
}
func TestReceiverReplayR02ProofTampering(t *testing.T) {
	for _, mode := range []string{"missing", "legacy_downgrade", "local_binding", "source_status", "marker_write", "policy", "counterexample"} {
		t.Run(mode, func(t *testing.T) {
			s := receiverCurrentR02(t, receiverSourceR01, "")
			c := receiverCheckR02(t, s)
			d := receiverDecisionR02(c)
			switch mode {
			case "missing":
				c.ReceiverR02 = nil
			case "legacy_downgrade":
				c.ReceiverR02 = nil
				c.ToolVersion = ReplayToolVersion
				c.ID = "b_" + Hash([]byte(ReplayToolVersion + "/" + s.Digest + "/replay/" + c.Function))[:32]
				d.ID = c.ID
				d.EvidenceIDs = []string{c.ID}
			case "local_binding":
				c.ReceiverR02.Locals["ticket"] = receiverValueR01{Kind: "input", Key: "value"}
			case "source_status":
				c.SourceStatus = "GUARD_AND_MARKER_PRESENT"
			case "marker_write":
				c.ReceiverR02.MarkerWrite.Quote = "forged"
			case "policy":
				c.Requirement.Normalization = "trim_space"
			case "counterexample":
				c.ReceiverR02.Counterexample.First["ticket"] = ""
			}
			out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
			if e == nil || out[0].Status != "UNRESOLVED" {
				t.Fatal("forged source approved", string(JSON(out)))
			}
		})
	}
}
func TestReceiverReplayR02UnifiedEntryAndPersistedProof(t *testing.T) {
	for _, safe := range []bool{false, true} {
		src := receiverSourceR01
		if safe {
			src = strings.Replace(src, `return strings.TrimSpace(value)`, `return "recorded"`, 1)
		}
		base := receiverSnapshotR01(t, src, "")
		dir := t.TempDir()
		for _, f := range base.Manifest.Files {
			p := dir + "/" + f.Path
			if e := writeReceiverTestFileR02(p, f.Data); e != nil {
				t.Fatal(e)
			}
		}
		calls := 0
		caller := func(_ context.Context, _ ModelConfig, p string, in, target interface{}) (Usage, error) {
			calls++
			if p == discoveryContract {
				target.(*ModelOutput).Findings = []ModelFinding{}
				return Usage{Requests: 1}, nil
			}
			data := in.(map[string]interface{})
			cs := data["business_checks"].([]BusinessCheck)
			if len(cs) != 1 || cs[0].ReceiverR02 == nil || data["receiver_replay_review_obligations_r02"] == nil || !strings.Contains(p, "receiver_repair_plan") {
				t.Fatal("receiver contract missing")
			}
			target.(*ReviewOutput).Decisions = []ReviewDecision{}
			target.(*ReviewOutput).BusinessDecisions = []BusinessDecision{receiverDecisionR02(cs[0])}
			return Usage{Requests: 1}, nil
		}
		store := Store{Root: t.TempDir()}
		r, e := runUnified(context.Background(), store, Request{Project: "receiver-r02", Path: dir, Mode: "audit", Model: qualityTestConfig()}, caller)
		if e != nil || calls != 2 || r.Quality.Execution != "COMPLETE" || r.Quality.BusinessChecks[0].ReceiverR02 == nil || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Gate != "REVIEW_REQUIRED" {
			t.Fatal(calls, e, string(JSON(r)))
		}
		var saved Report
		if e = json.Unmarshal(JSON(r), &saved); e != nil {
			t.Fatal(e)
		}
		c := saved.Quality.BusinessChecks[0]
		if !receiverBusinessCanonicalR02(receiverCurrentR02(t, src, ""), c) || (!safe && c.Proposal.ReceiverPlanR02 == nil) {
			t.Fatal("persisted source/plan lost")
		}
	}
}
func TestReceiverReplayR02FourWorkerIsolation(t *testing.T) {
	for _, name := range []string{"alpha", "beta", "gamma", "delta"} {
		name := name
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := receiverCurrentR02(t, receiverSourceR01+"\n// source "+name, "")
			c := receiverCheckR02(t, s)
			d := receiverDecisionR02(c)
			if out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s)); e != nil || out[0].Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" {
				t.Fatal(e, string(JSON(out)))
			}
			other := receiverCurrentR02(t, receiverSourceR01+"\n// foreign "+name, "")
			if receiverBusinessCanonicalR02(other, c) {
				t.Fatal("foreign source proof reused")
			}
		})
	}
}
