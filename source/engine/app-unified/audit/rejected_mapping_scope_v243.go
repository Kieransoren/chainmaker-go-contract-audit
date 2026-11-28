package audit

import (
	"regexp"
	"strings"
)

// Only a closed, occurrence-local list of explicit mappings can bind the plural
// false flag. Recompute every input and conversion; do not infer safety from the
// prose or remove structured source-bound withdrawal proof requirements.
const RejectedMappingScopePolicy243 = "source-recomputed-closed-mapping-list/1.0"

const rejectedMappingPair243 = `[+-]?[0-9]{1,24}[ \t]*(?:→|->)[ \t]*[+-]?[0-9]{1,24}`

var closedRejectedMapping243 = regexp.MustCompile(`([（(])((?:例如|比如|如)[ \t]*` + rejectedMappingPair243 + `(?:[ \t]*[、，,][ \t]*` + rejectedMappingPair243 + `)*)[ \t]*([）)])[ \t]*(?:均|都|全部)[ \t]*passes_parse_and_range_guards[ \t]*=[ \t]*false[，,][ \t]*属于被(?:范围检查|范围校验|范围守卫)拒绝的输入[，,][ \t]*(?:不构成绕过|不能构成绕过|无法绕过|不是绕过)[ \t]*$`)
var mappingPair243 = regexp.MustCompile(`([+-]?[0-9]{1,24})[ \t]*(?:→|->)[ \t]*([+-]?[0-9]{1,24})`)

func closedRejectedMappingScope243(n NumericTrace, sentence string, loc []int) (bool, []string) {
	if len(loc) < 4 || loc[0] < 0 || loc[1] < loc[0] || loc[1] > len(sentence) {
		return false, nil
	}
	for _, match := range closedRejectedMapping243.FindAllStringSubmatchIndex(sentence, -1) {
		// The plain-integer matcher stops at the first arrow. Bind only its exact
		// introducer and input; another list cannot borrow this list's false flag.
		if match[4] != loc[0] || match[5] < loc[1] || rejectedListOuterDenial223.MatchString(sentence[:match[0]]) {
			continue
		}
		open, close := sentence[match[2]:match[3]], sentence[match[6]:match[7]]
		if (open == "（" && close != "）") || (open == "(" && close != ")") {
			continue
		}
		var checks []string
		for _, pair := range mappingPair243.FindAllStringSubmatch(sentence[match[4]:match[5]], -1) {
			actual := n.evaluate(pair[1])
			if !actual.Parsed || actual.Converted != pair[2] {
				checks = append(checks, "NUMERIC_MAPPING_CONTRADICTS_SOURCE:"+pair[1]+"->"+pair[2])
			}
			if actual.Passes {
				checks = append(checks, "NUMERIC_REJECTION_CLAIM_CONTRADICTS_SOURCE:"+pair[1])
			}
		}
		return true, checks
	}
	return false, nil
}

func hasRejectedMappingFlag243(sentence string) bool {
	return strings.Contains(sentence, "passes_parse_and_range_guards") && strings.Contains(sentence, "false")
}
