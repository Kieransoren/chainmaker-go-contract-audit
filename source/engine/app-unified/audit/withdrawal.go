package audit

import "strings"

const withdrawalPolarityCheck = "WITHDRAWAL_BASIS_ASSERTS_SAME_RISK"

// Inspect only an explicit verdict on this candidate. Descriptions of source
// facts, earlier findings and hypothetical consequences are not verdicts.
func withdrawalAffirmsFinding(f Finding, d ReviewDecision) bool {
	if d.Disposition != "withdraw" || f.Category == "" {
		return false
	}
	text := strings.ToLower(strings.TrimSpace(d.Basis))
	text = strings.TrimRight(text, "。.!！ \t\r\n")
	// Use the last sentence so that an earlier risk quoted for correction is
	// not taken as the reviewer's final conclusion.
	if i := strings.LastIndexAny(text, "。.!！?？\n"); i >= 0 {
		text = strings.TrimSpace(text[i+1:])
	}
	for _, marker := range []string{"如果", "假设", "若", "可能", "原报告", "原判", "假如", "仅当", "声称", "是否", "引述", "原先", "据称", "假定", "除非", "例如", "举例", "“", "”", "「", "」", "\"", "`", " if ", "if ", "unless ", "would ", "might ", "previous ", "original ", "quoted ", "whether "} {
		if strings.Contains(text, marker) {
			return false
		}
	}
	clauses := strings.FieldsFunc(text, func(r rune) bool {
		return strings.ContainsRune("，,；;：:", r)
	})
	if len(clauses) == 0 {
		return false
	}
	end := strings.Join(strings.Fields(clauses[len(clauses)-1]), "")
	for _, prefix := range []string{"因此", "所以", "故", "结论为", "结论是"} {
		end = strings.TrimPrefix(end, prefix)
	}
	category := strings.ToLower(f.Category)
	for _, subject := range []string{"", "本项", "该路径", "该代码", "此处", "该合约", "该实现"} {
		for _, verdict := range []string{"违反", "确实违反", "构成", "确认存在", "已确认存在"} {
			for _, suffix := range []string{"", "规则", "风险", "漏洞"} {
				if end == subject+verdict+category+suffix {
					return true
				}
			}
		}
	}
	names := []string{category}
	switch f.Category {
	case "CM-G06":
		names = append(names, "权限绕过", "越权", "authorizationbypass", "accesscontrolbypass")
	case "CM-G07":
		names = append(names, "重入", "reentrancy")
	}
	for _, name := range names {
		for _, verdict := range []string{name + "成立", name + "风险成立", name + "漏洞已确认", "确认存在" + name, name + "isconfirmed", name + "confirmed", "confirmed" + name} {
			if end == verdict {
				return true
			}
		}
	}
	return end == "thisviolates"+category || end == "violates"+category
}
