package audit

import (
	"regexp"
	"strings"
)

const nestedLaterReadErrorCode = "BUSINESS_NESTED_LATER_MARKER_READ_ERROR_UNSPECIFIED"
const nestedMarkerAlternativeCode = "BUSINESS_NESTED_MARKER_ALTERNATIVE_UNPROVED"

var nestedLaterEmptyMarkerRead = regexp.MustCompile(`(?:后续|第二次|再次|后一次)[^。；;\n]{0,76}?(?:GetState|lookup|读取到|读到|读回|读取的是|读取)[^，,。；;\n]{0,48}?(空(?:标记(?:值)?|字符串|串|值))`)
var nestedReadNil = regexp.MustCompile(`(?i)(?:(?:GetState|lookup|读取|读状态)[^，,。；;\n]{0,24}(?:无错误|未报错|成功返回|返回[ \t]*nil[ \t]*(?:错误|error)|错误(?:为|是)[ \t]*nil)|(?:且|并且|并)[ \t]*(?:无错误|未报错|(?:err(?:or)?|错误)[ \t]*(?:==|为|是)[ \t]*nil))`)
var nestedEveryReadNil = regexp.MustCompile(`(?i)(?:两次|前后两次|每次|各次)[^，,。；;\n]{0,18}(?:GetState|SDK(?:调用|读写)?|读取|读写)[^，,。；;\n]{0,18}(?:均|都|皆)[ \t]*(?:无错误|不报错|返回[ \t]*nil[ \t]*(?:错误|error))`)
var nestedDoubtfulRead = regexp.MustCompile(`(?:是否|无法确定|可能|未确认)`)
var nestedLaterWrite = regexp.MustCompile(`(?i)(?:PutState|persist|stamp|写入|写操作)`)
var nestedUnprovedReadSuccess = regexp.MustCompile(`(?:未保证|未确认|不保证|无法保证|不能保证|未成功|不一定|并非|不是|可能)`)
var nestedMarkerAlternative = regexp.MustCompile(`(?i)(?:或|或者)[ \t]*(?:非空(?:的)?派生值|对[ \t]*[\x60]?[a-z_][a-z0-9_]*[\x60]?[ \t]*(?:做|进行)非空编码)(?:[ \t]*$|[ \t]*[，,。；;）)\n])`)

func nestedMarkerInputFailure(c BusinessCheck, d BusinessDecision) bool {
	if d.Disposition != "candidate_violation" || c.Delegation == nil || len(c.Delegation.Operations) != 3 {
		return false
	}
	for _, cause := range c.Causes {
		if cause.Code == nestedMarkerInputCause {
			return true
		}
	}
	return false
}

func laterMarkerReadErrorsUnspecified(text string) [][]int {
	for _, loc := range nestedEveryReadNil.FindAllStringIndex(text, -1) {
		if assertedNestedProseSpan(text, loc[0], loc[1]) {
			return nil
		}
	}
	var spans [][]int
	for _, loc := range nestedLaterEmptyMarkerRead.FindAllStringSubmatchIndex(text, -1) {
		if strings.HasSuffix(text[:loc[2]], "非") || strings.HasSuffix(text[:loc[2]], "不为") || strings.HasSuffix(text[:loc[2]], "不是") {
			continue
		}
		end := len(text)
		if boundary := strings.IndexAny(text[loc[1]:], "。；;\n"); boundary >= 0 {
			end = loc[1] + boundary
		}
		laterAttempt := text[loc[0]:end]
		if nestedDoubtfulRead.MatchString(text[loc[0]:loc[1]]) {
			continue
		}
		// A nil error from a subsequent write is not evidence for this read.
		// Only truncate after the described read result: 写入 inside
		// "先前写入的空标记" is part of the value's description.
		if write := nestedLaterWrite.FindStringIndex(text[loc[1]:end]); write != nil {
			laterAttempt = text[loc[0] : loc[1]+write[0]]
		}
		explicit := false
		for _, proof := range nestedReadNil.FindAllStringIndex(laterAttempt, -1) {
			if !nestedUnprovedReadSuccess.MatchString(laterAttempt[proof[0]:proof[1]]) {
				explicit = explicit || assertedNestedProseSpan(text, loc[0]+proof[0], loc[0]+proof[1])
			}
		}
		if !explicit {
			spans = append(spans, loc[:2])
		}
	}
	return spans
}
