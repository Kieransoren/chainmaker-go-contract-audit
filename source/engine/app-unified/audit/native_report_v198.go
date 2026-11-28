package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

const NativeReportPolicy198 = "source-native-report/1.0"

type NativeReportModelText198 struct {
	Reason        string `json:"reason"`
	Preconditions string `json:"preconditions"`
	Basis         string `json:"basis"`
	Suggestion    string `json:"suggestion"`
}

type NativeReportBinding198 struct {
	Actor           string                   `json:"actor"`
	Policy          string                   `json:"policy"`
	SourceDigest    string                   `json:"source_digest"`
	SDKInterfaceSHA string                   `json:"sdk_interface_sha256"`
	TraceID         string                   `json:"trace_id"`
	TraceSHA        string                   `json:"trace_sha256"`
	CasesSHA        string                   `json:"conditional_cases_sha256"`
	ModelText       NativeReportModelText198 `json:"original_model_text"`
	Reason          string                   `json:"rendered_reason"`
	Preconditions   string                   `json:"rendered_preconditions"`
	FactualBasis    string                   `json:"host_factual_basis"`
	ModelTextStatus string                   `json:"model_text_status"`
	Scope           string                   `json:"scope"`
}

// Render only narrow HOST source facts after every original review check.
// Original model text/basis is preserved; this never validates its semantics.
func nativeReportBinding198(s Snapshot, c CandidateRecord, effective Finding) *NativeReportBinding198 {
	if effective.Category != "CM-G05" || c.Draft.Category != effective.Category || effective.Evidence != c.Draft.Evidence || c.ID == "" || len(c.Checks) != 0 || (c.Disposition != "accept" && c.Disposition != "revise") || ValidateEvidence(s, effective.Evidence) != nil || s.nativeStages196 == nil {
		return nil
	}
	ref := sdkReference(s)
	if ref.Status != "DECLARED_VERSION_MATCH" || len(ref.InterfaceSHA) != 64 || len(s.Digest) != 64 {
		return nil
	}
	// Rebuild from fixed source rather than trusting the cached/report object.
	fresh := SourceNativeStages196(s)
	if fresh.Status != "BOUNDED_SOURCE_ANALYSIS_ONLY" || fresh.SourceDigest != s.Digest || !nativeAnalysesEquivalent199(fresh, *s.nativeStages196) {
		return nil
	}
	var chosen *NativeStageTrace196
	for i := range fresh.Traces {
		trace := &fresh.Traces[i]
		matches := false
		for _, stage := range trace.Stages {
			matches = matches || factOverlaps(effective.Evidence, stage.Evidence)
		}
		if matches {
			if chosen != nil {
				return nil
			}
			chosen = trace
		}
	}
	if chosen == nil || len(chosen.Stages) != 3 || len(chosen.SDKCalls) != 5 || len(chosen.Cases) != 16 {
		return nil
	}
	trace := *chosen
	if ValidateEvidence(s, trace.Evidence) != nil {
		return nil
	}
	for _, stage := range trace.Stages {
		if ValidateEvidence(s, stage.Evidence) != nil {
			return nil
		}
	}
	for _, call := range trace.SDKCalls {
		if ValidateEvidence(s, call) != nil {
			return nil
		}
	}
	for _, guard := range trace.Guards {
		if ValidateEvidence(s, guard.Evidence) != nil {
			return nil
		}
	}
	binding := &NativeReportBinding198{Actor: "HOST_SOURCE_VERIFIER", Policy: NativeReportPolicy198, SourceDigest: s.Digest, SDKInterfaceSHA: ref.InterfaceSHA, TraceID: trace.ID, TraceSHA: Hash(JSON(trace)), CasesSHA: Hash(JSON(trace.Cases)), ModelText: NativeReportModelText198{effective.Reason, effective.Preconditions, c.Basis, effective.Suggestion}, ModelTextStatus: "UNREVIEWED_NOT_APPROVED_BY_HOST_FACTS"}
	parts := []string{
		fmt.Sprintf("来源：程序根据固定源码重算数值事实（%s，%s），以下为HOST事实说明，非模型原文。", binding.Policy, binding.TraceID),
		fmt.Sprintf("A0表示原解析金额%s；A1表示该变量自增后的机器值；S0/R0表示原读入的%s/%s，S1/R1表示两次算术得到的写入候选参数。", trace.Symbols["A0"], trace.Symbols["S0"], trace.Symbols["R0"]),
		"以固定w位有符号整数解释源码：A1=wrap_w(A0+1)，S1=wrap_w(S0-A1)，R1=wrap_w(R0+A1)。三步分别判断回绕；源中自增前的金额guard使用A0，后两步使用A1，不再额外加1。",
		"数学条件必须分开：若0<=A0<MaxInt，则自增不回绕且A1=A0+1；若A0=MaxInt，则A1=MinInt，不能把A1一概写成数学整数A0+1。即便R0=MaxInt-A0，在A0=MaxInt、R0=0时，0+MinInt的receiver加法不回绕；该分支在当前源码是否通过guard，由对应案例单独给出。",
	}
	for _, item := range trace.Cases {
		if !item.Allows || !item.Parsed || len(item.Steps) != 3 {
			continue
		}
		if !strings.HasPrefix(item.Input.ID, "normal_") && !strings.HasPrefix(item.Input.ID, "zero_") && !strings.HasPrefix(item.Input.ID, "max_") && !strings.HasPrefix(item.Input.ID, "receiver_boundary_") {
			continue
		}
		parts = append(parts, fmt.Sprintf("条件案例%s（w=%d，S0=%s，R0=%s，A0=%s）：A1=%s，S1=%s，R1=%s；自增/sender减法/receiver加法回绕分别为%t/%t/%t。", item.Input.ID, item.Input.Bits, item.Input.Sender, item.Input.Receiver, item.A0, item.A1, item.Sender, item.Receiver, item.Steps[0].Wrap, item.Steps[1].Wrap, item.Steps[2].Wrap))
	}
	parts = append(parts, "这些是条件源码算术与拟写入参数，不是已观测账本余额。是否违反实际业务声明、原模型依据与修复建议仍需单独复核。")
	binding.Reason = strings.Join(parts, " ")
	conditions := []string{"来源：程序生成的条件说明。仅在已进入所列函数、按顺序执行、账户键不同、同一固定int位宽w为32或64、相关解析成功、SDK读取正常返回且error为nil时解释这些算术案例；全部实际源码guard均须沿未拒绝分支通过。"}
	for _, guard := range trace.Guards {
		conditions = append(conditions, "保留源码guard：`"+guard.Evidence.Quote+"`。")
	}
	conditions = append(conditions, fmt.Sprintf("写入候选按源码顺序%s产生，两次SDK PutStateFromKey调用均须正常返回nil错误，才到达所列Success；任一已检查读写错误都沿源码拒绝路径传播。", strings.Join(trace.WriteOrder, " -> ")))
	conditions = append(conditions, "32/64位是明确的条件替代，不是检测到的部署位宽。写入候选不证明SDK效果、提交/回滚、并发、真实路由可达性或补丁有效性；没有执行上传源码。")
	binding.Preconditions = strings.Join(conditions, " ")
	binding.FactualBasis = "HOST_SOURCE_VERIFIER仅以绑定的源码阶段、guard、SDK接口及逐步数学/机器值支持上列条件事实；原模型reviewer basis完整另存，未因此获得正确性认可。"
	binding.Scope = "受限直接解析/读取/守卫/一次自增/两次计算/已检查写入路径；不证明漏洞业务影响、整体安全、模型原文、部署状态或修复有效性，不替代人工终审。"
	if len(binding.Reason) > 7200 || len(binding.Preconditions) > 7200 {
		return nil
	}
	return binding
}

// Compare the same complete public typed record, with deterministic encoding.
// Public trace IDs/provenance hashes keep the original indented JSON() format.
func nativeAnalysesEquivalent199(left, right NativeStageAnalysis196) bool {
	a, ea := json.Marshal(left)
	b, eb := json.Marshal(right)
	return ea == nil && eb == nil && bytes.Equal(a, b)
}
