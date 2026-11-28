package audit

import (
	"regexp"
	"strings"
)

// This recognizes a list-local assertion that the listed inputs are rejected.
// factualChecks still recomputes every input from the original source; this
// scope is never a bypass for mappings, positive claims or proposed advice.
const RejectedExampleScopePolicy223 = "source-recomputed-negative-example-list/1.0"

var closedRejectedSuffix223 = regexp.MustCompile(`^[）)][ \t]*(?:在(?:窄化|转换)前)?(?:已|均|都|全部)?(?:因[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*(?:>=|<=|>|<|==|!=)[ \t]*[+-]?[0-9]{1,24}[ \t]*)?被(?:范围检查|范围校验|范围守卫|检查|守卫)?拒绝[，,][ \t]*(?:不构成绕过|不能构成绕过|无法绕过|不是绕过|属于被拒绝输入而非绕过)[ \t]*$`)
var rejectedListOuterDenial223 = regexp.MustCompile(`不能说|不能声称|不应声称|并非|不是|没有证据|未证明|尚未证明|可能|也许|或许|未必|不一定`)

func closedRejectedExampleList223(sentence string, loc []int) bool {
	if len(loc) < 4 || loc[0] < 0 || loc[1] < loc[0] || loc[1] > len(sentence) || !closedRejectedSuffix223.MatchString(sentence[loc[1]:]) {
		return false
	}
	// A different earlier sentence/list cannot license this occurrence. Reject
	// outer denial/uncertainty rather than interpreting it as source evidence.
	before := sentence[:loc[0]]
	if cut := strings.LastIndexAny(before, "，,。；;\n"); cut >= 0 {
		before = before[cut+len(string([]rune(before[cut:])[0])):]
	}
	return !rejectedListOuterDenial223.MatchString(before)
}
