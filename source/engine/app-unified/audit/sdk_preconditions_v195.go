package audit

import (
	"fmt"
	"regexp"
	"strings"
)

const SDKSuccessPreconditionPolicy195 = "source-sdk-preconditions/1.0"

// This proves only the explicitly rendered local SDK outcome conditions.
// It never approves the model's reason, advice, reachability or ledger effects.
type SDKSuccessPreconditionBinding195 struct {
	Actor             string   `json:"actor"`
	Policy            string   `json:"policy"`
	SourceDigest      string   `json:"source_digest"`
	SDKVersion        string   `json:"declared_sdk_version"`
	SDKInterfaceSHA   string   `json:"sdk_interface_sha256"`
	PathID            string   `json:"path_id"`
	PathSHA           string   `json:"path_sha256"`
	FailedOperation   string   `json:"failed_sdk_operation"`
	RequiredNilErrors []string `json:"required_nil_sdk_errors"`
	OtherGuards       []string `json:"other_guard_requirements"`
	ModelText         string   `json:"original_model_preconditions"`
	Text              string   `json:"rendered_preconditions"`
}

func sdkPreconditionsEnabled195(s Snapshot) bool {
	return !s.legacySDKPreconditions195 && modernTextBounds(s)
}

func sdkSuccessPreconditions195(s Snapshot, f Finding) *SDKSuccessPreconditionBinding195 {
	if !sdkPreconditionsEnabled195(s) || f.Category != "CM-G04" || s.sdkSuccessPaths194 == nil || ValidateEvidence(s, f.Evidence) != nil {
		return nil
	}
	a := s.sdkSuccessPaths194
	if a.SourceDigest != s.Digest || a.Version != SDKSuccessPathVersion194 || a.Status != "BOUNDED_SOURCE_ANALYSIS_ONLY" {
		return nil
	}
	ref := sdkReference(s)
	if ref.Status != "DECLARED_VERSION_MATCH" {
		return nil
	}
	var selected *SDKSuccessPath194
	for i := range a.Paths {
		p := &a.Paths[i]
		if len(p.UnconstrainedErrors) != 1 || p.Version != SDKSuccessPathVersion194 || p.SourceDigest != s.Digest {
			continue
		}
		original := *p
		original.ID = ""
		if p.ID != "sp_"+Hash([]byte(SDKSuccessPathVersion194 + "\x00" + s.Digest + "\x00" + string(JSON(original))))[:32] {
			continue
		}
		var failed *SDKPathOperation194
		for j := range p.Operations {
			if p.Operations[j].ID == p.UnconstrainedErrors[0] {
				failed = &p.Operations[j]
			}
		}
		if failed == nil || !factOverlaps(f.Evidence, failed.SDKCall) && !factOverlaps(f.Evidence, failed.CallerCall) {
			continue
		}
		if selected != nil {
			return nil
		} // One helper may serve several distinct callers.
		selected = p
	}
	if selected == nil {
		return nil
	}
	p := selected
	for _, e := range []Evidence{p.Evidence, p.Success} {
		if ValidateEvidence(s, e) != nil {
			return nil
		}
	}
	ops := map[string]SDKPathOperation194{}
	for _, o := range p.Operations {
		if o.ID == "" || ref.Methods[o.Method] == "" || ValidateEvidence(s, o.SDKCall) != nil || ValidateEvidence(s, o.CallerCall) != nil {
			return nil
		}
		if _, ok := ops[o.ID]; ok {
			return nil
		}
		ops[o.ID] = o
	}
	for _, g := range p.Guards {
		if ValidateEvidence(s, g.Evidence) != nil {
			return nil
		}
	}
	for _, id := range p.RequiredNilErrors {
		if _, ok := ops[id]; !ok || id == p.UnconstrainedErrors[0] {
			return nil
		}
	}
	failed := ops[p.UnconstrainedErrors[0]]
	b := &SDKSuccessPreconditionBinding195{Actor: "HOST_SOURCE_VERIFIER", Policy: SDKSuccessPreconditionPolicy195, SourceDigest: s.Digest, SDKVersion: ref.DeclaredVersion, SDKInterfaceSHA: ref.InterfaceSHA, PathID: p.ID, PathSHA: Hash(JSON(p)), FailedOperation: failed.ID, RequiredNilErrors: append([]string{}, p.RequiredNilErrors...), OtherGuards: []string{}, ModelText: f.Preconditions}
	parts := []string{fmt.Sprintf("来源：程序根据固定源码生成SDK结果路径条件（%s，%s）。假设已经进入函数%s，参数求值及各SDK调用正常返回；这是局部顺序条件，不证明实际路由或可达性。", b.Policy, b.PathID, p.Function), fmt.Sprintf("本候选未检查的%s %s调用返回error != nil（SDK错误）；位置%s:%d。", failed.ID, failed.Method, failed.SDKCall.File, failed.SDKCall.StartLine)}
	for _, id := range p.RequiredNilErrors {
		o := ops[id]
		parts = append(parts, fmt.Sprintf("同时，%s %s返回error == nil（调用成功）；位置%s:%d。", id, o.Method, o.SDKCall.File, o.SDKCall.StartLine))
	}
	for _, g := range p.Guards {
		switch g.Kind {
		case "OTHER_GUARD_ASSUMED_FALSE":
			b.OtherGuards = append(b.OtherGuards, g.Required)
			parts = append(parts, "并且，其他拒绝条件必须不成立：`"+g.Required+"`。这是一项单独假设，不由SDK错误推导返回值。")
		case "HELPER_RETURNS_NIL_GUARD_ALWAYS_FALSE":
			parts = append(parts, "辅助函数恒返回nil错误，其调用方的这个错误guard并未检查被丢弃的SDK错误。")
		}
	}
	parts = append(parts, "以上条件以且组合；任一已检查SDK调用返回非nil错误时，源程序拒绝并不能到达所列Success。未运行上传源码，不证明实际SDK失败、读取值、账本变化、提交/回滚、并发或修复有效性。")
	b.Text = strings.Join(parts, " ")
	if len(b.Text) > 7200 {
		return nil
	} // Never truncate a required condition.
	return b
}

func sdkPreconditionInput195(s Snapshot, f Finding) map[string]interface{} {
	b := sdkSuccessPreconditions195(s, f)
	if b == nil {
		return nil
	}
	return map[string]interface{}{"actor": b.Actor, "policy": b.Policy, "source_digest": b.SourceDigest, "path_id": b.PathID, "failed_sdk_operation": b.FailedOperation, "required_nil_sdk_errors": b.RequiredNilErrors, "other_guard_requirements": b.OtherGuards, "scope": "HOST renders these conjunctive local preconditions for a validated accept/revise, while preserving original model text. This does not prove original prose, reachability, reason, advice or ledger effects; do not credit HOST-generated conditions to the model."}
}

// A narrow, source-bound quoted-criticism exemption. A separate later positive
// false claim is visited independently by the existing caller/helper checker.
func quotedForwardCriticism195(s Snapshot, text string, start, end int) bool {
	if !sdkPreconditionsEnabled195(s) {
		return false
	}
	if critic, negated := attributedQuotedCriticism222(text, start, end); critic {
		return !negated
	}
	for _, q := range [][2]string{{"“", "”"}, {"「", "」"}} {
		open := strings.LastIndex(text[:start], q[0])
		if open < 0 || start-open > 512 || strings.LastIndex(text[:start], q[1]) > open {
			continue
		}
		close := strings.Index(text[end:], q[1])
		if close < 0 || close > 512 {
			continue
		}
		after := text[end+close+len(q[1]):]
		if strings.HasPrefix(after, "表述与源码不符") || strings.HasPrefix(after, "表述不符合源码") {
			return true
		}
	}
	return false
}

var explicitReadNil195 = regexp.MustCompile(`GetState(?:调用)?(?:返回nil(?:错误|error)|返回的?(?:错误|error)(?:为|是|==|=)nil)`)
var explicitReadFailureSuccess195 = regexp.MustCompile(`GetState(?:调用)?返回非nil(?:错误|error)(?:时)?(?:仍|也|仍然)(?:可|会|能)?(?:返回)?(?:sdk\.Success|成功(?:响应)?)`)

func readSuccessSpecified195(text string, old func(string) bool) bool {
	normalized := strings.NewReplacer(" ", "", "`", "", "\t", "").Replace(text)
	normalized, ok := normalizedReadCalls(normalized)
	if !ok {
		return false
	}
	for _, loc := range explicitReadFailureSuccess195.FindAllStringIndex(normalized, -1) {
		if !attributedBoundsCriticismConfigured(normalized, loc[0], loc[1], true) {
			return false
		}
	}
	if old(text) {
		return true
	}
	for _, loc := range explicitReadNil195.FindAllStringIndex(normalized, -1) {
		before := normalized[:loc[0]]
		negative := false
		for _, word := range []string{"不是", "并非", "不要认为", "不能认为", "不要求", "无需", "无须"} {
			negative = negative || strings.HasSuffix(before, word)
		}
		if !negative && !attributedBoundsCriticismConfigured(normalized, loc[0], loc[1], true) {
			return true
		}
	}
	return false
}
