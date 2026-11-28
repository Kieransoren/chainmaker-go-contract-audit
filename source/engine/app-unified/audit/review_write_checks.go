package audit

import (
	"regexp"
	"strings"
)

const checkedWriteContradiction = "CHECKED_SDK_WRITE_ERROR_CONTRADICTS_SOURCE"

// Bind the named operation exactly. Evidence spanning another statement or a
// call with potentially effectful arguments does not identify a unique write.
func checkedWriteForReview(s Snapshot, f Finding) (discoveryWriteCheck, bool) {
	if s.checkedSDKWrites != nil {
		for _, check := range *s.checkedSDKWrites {
			if check.Write == f.Evidence && !check.nestedCalls {
				return check, true
			}
		}
	}
	return discoveryWriteCheck{}, false
}

func addCheckedWriteReview(s Snapshot, f Finding, input map[string]interface{}) {
	if check, ok := checkedWriteForReview(s, f); ok {
		input["host_checked_sdk_write"] = check
		input["host_checked_sdk_write_scope"] = discoveryWriteCheckScope
	}
}

const checkedWriteOperation = `(?:写入(?:操作)?|写操作)`

var checkedWriteDenial = regexp.MustCompile(`(?:没有|未曾?|并未)(?:显式)?(?:检查|判断|处理)(?:该次|本次)?` + checkedWriteOperation +
	`(?:是否成功|的?(?:返回的?)?错误)|` + checkedWriteOperation + `的?错误(?:被忽略|未处理)`)

// This recognizes direct claims about the bound write only. Unrecognized
// language, other concerns, and qualified or quoted claims remain for review.
func deniesCheckedWrite(text string) bool {
	for _, at := range checkedWriteDenial.FindAllStringIndex(text, -1) {
		prefix := text[:at[0]]
		if start := strings.LastIndexAny(prefix, "。!?！？；;\n"); start >= 0 {
			prefix = prefix[start:]
		}
		if strings.ContainsAny(prefix, "\"“”「」『』") {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(text[at[1]:]), "的说法") {
			continue
		}
		qualified := false
		for _, qualifier := range []string{"如果", "若", "假设", "不能说", "不能认定", "无法认定", "误称", "声称", "不意味着"} {
			qualified = qualified || strings.Contains(prefix, qualifier)
		}
		if !qualified {
			return true
		}
	}
	return false
}
