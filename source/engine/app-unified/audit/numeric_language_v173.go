package audit

import (
	"regexp"
	"strconv"
	"strings"
)

var machineGuardFlag = regexp.MustCompile(`\bpasses_(?:parse_and_range_guards|guards)\s*[:=]\s*(true|false)\b`)
var machineParseFlag = regexp.MustCompile(`\bparse_succeeds\s*[:=]\s*(true|false)\b`)
var machineConverted = regexp.MustCompile(`\bconverted\s*[:=]\s*([+-]?[0-9]{1,24})\b`)
var machineAffirmativeBypass = regexp.MustCompile(`仍可绕过|仍能绕过|却可绕过|依然能绕过|仍可通过|仍能通过`)

// A boolean quoted in prose is recomputed, never trusted as a model assertion.
func numericMachineRejection(n NumericTrace, input, clause string) (bool, []string) {
	flags := machineGuardFlag.FindAllStringSubmatch(clause, -1)
	if len(flags) == 0 {
		return false, nil
	}
	if len(flags) != 1 {
		return false, []string{"NUMERIC_MACHINE_CASE_AMBIGUOUS:" + input}
	}
	r := n.evaluate(input)
	checks := []string{}
	if flags[0][1] != strconv.FormatBool(r.Passes) {
		checks = append(checks, "NUMERIC_MACHINE_GUARD_FLAG_MISMATCH:"+input)
	}
	parsed := machineParseFlag.FindAllStringSubmatch(clause, -1)
	converted := machineConverted.FindAllStringSubmatch(clause, -1)
	if len(parsed) > 1 || len(converted) > 1 {
		checks = append(checks, "NUMERIC_MACHINE_CASE_AMBIGUOUS:"+input)
	}
	if len(parsed) == 1 && parsed[0][1] != strconv.FormatBool(r.Parsed) {
		checks = append(checks, "NUMERIC_MACHINE_PARSE_FLAG_MISMATCH:"+input)
	}
	if len(converted) == 1 && converted[0][1] != r.Converted {
		checks = append(checks, "NUMERIC_MACHINE_CONVERTED_MISMATCH:"+input)
	}
	return flags[0][1] == "false" && !r.Passes && len(checks) == 0, checks
}

// Recognize a signed bit-width statement, not an input-value mapping. Bare
// arrows, wrong widths and int8(64)->8 arithmetic remain ordinary checked claims.
func numericWidthMention(n NumericTrace, field string, loc []int) bool {
	text := field[loc[0]:loc[1]]
	m := numericMapping.FindStringSubmatch(text)
	if len(m) != 3 || strings.Contains(text, "int") || m[1] != strconv.Itoa(n.ParseBits) || m[2] != strconv.Itoa(n.Bits) {
		return false
	}
	compact := func(v string) string { return strings.NewReplacer(" ", "", "`", "", "\t", "").Replace(v) }
	before := []rune(compact(field[:loc[0]]))
	if len(before) > 12 {
		before = before[len(before)-12:]
	}
	if !strings.HasSuffix(string(before), "有符号") && !strings.HasSuffix(string(before), "位宽") {
		return false
	}
	after := compact(field[loc[1]:])
	return strings.HasPrefix(after, "位收窄") || strings.HasPrefix(after, "位窄化") || strings.HasPrefix(after, "位转换")
}
