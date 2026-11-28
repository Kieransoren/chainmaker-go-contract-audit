package audit

import (
	"regexp"
	"strconv"
	"strings"
)

const numericConversionExampleCheck = "SOURCE_NUMERIC_EXAMPLE_CONTRADICTS_CONVERSION"
const numericGuardExampleCheck = "SOURCE_NUMERIC_EXAMPLE_REJECTED_BY_RANGE"

var sourceConversionExample = regexp.MustCompile(`(?:\b(u?int(?:8|16|32))[\t ]*\([\t ]*([+-]?[0-9]{1,24})[\t ]*\)|([+-]?[0-9]{1,24}))[\t ]*(回绕(?:为|成)|截断(?:为|成)|窄化(?:为|成)|转换(?:为|成)|→|->|=)[\t ]*([+-]?[0-9]{1,24})`)
var sourceConversionContext = regexp.MustCompile(`(?:回绕|截断|窄化|收窄|取模)`)
var namedIntegerConversion = regexp.MustCompile(`\b(u?int(?:8|16|32))\b`)
var sourceRangePassed = regexp.MustCompile(`^[）),， \t]*(?:等[，, \t]*)?(?:均|都|仍|也)?(?:可|能|会)?通过(?:了)?(?:该|源码的)?(?:范围检查|范围校验|范围守卫)`)
var sourceRangeMembership = regexp.MustCompile(`^[）),， \t]*(?:等[，, \t]*)?(?:均|都)?(?:落在|位于)[ \t]*[\[［][ \t]*(-?[0-9]+)[ \t]*[,，][ \t]*(-?[0-9]+)[ \t]*[\]］][ \t]*(?:区间)?内`)
var sourceRangeGroup = regexp.MustCompile(`^[）),， \t]*(?:等[，, \t]*)?(?:均|都)`)

// Check explicit claims about the parser and narrowing bound to this finding.
// Source conversion does not establish a runtime state change.
func sourceConversionExamples(s Snapshot, f Finding, basis string, proof *ModularScopeProof220) []SemanticGuardWitness218 {
	var failures []SemanticGuardWitness218
	for _, field := range []struct{ name, text string }{
		{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis},
	} {
		if len(field.text) > 8192 {
			continue
		}
		examples := sourceConversionExample.FindAllStringSubmatchIndex(field.text, 16)
		for i, example := range examples {
			start, end := example[0], example[1]
			if !conversionTextBoundary(field.text, start, end) || !sourceConditionOccurrence218(field.text, start, end) {
				continue
			}
			var input string
			if example[2] >= 0 {
				if field.text[example[2]:example[3]] != proof.NarrowType {
					continue
				}
				input = field.text[example[4]:example[5]]
			} else {
				context := afterBoundary215(field.text[:example[6]], "。；;\n")
				operator := field.text[example[8]:example[9]]
				if !boundUntypedConversionExample(context, operator, proof.NarrowType) {
					continue
				}
				input = field.text[example[6]:example[7]]
			}
			claimed, err := strconv.ParseInt(field.text[example[10]:example[11]], 10, 64)
			actual, parsed := recomputeSourceConversion(proof, input)
			if parsed && err == nil && claimed == actual {
				if (actual < proof.sourceGuard.Min || actual > proof.sourceGuard.Max) &&
					sourceRangePassClaim(field.text, examples[i:], proof) {
					failures = append(failures, semanticWitness218(
						s, field.name, field.text, start, end, numericGuardExampleCheck, proof.References,
						"This conversion's actual result is outside the source's checked interval. Describe it as rejected by that guard or remove it from the list of claimed passing examples.",
					))
				}
				continue
			}
			failures = append(failures, semanticWitness218(
				s, field.name, field.text, start, end, numericConversionExampleCheck, proof.References,
				"Correct or remove this field's numeric example. The source checks for a decimal parse error before converting. Use the actual parse width and target integer type. A correct conversion alone does not establish source guard passage or any SDK or ledger effect.",
			))
		}
	}
	return failures
}

func sourceRangePassClaim(text string, examples [][]int, proof *ModularScopeProof220) bool {
	firstEnd := examples[0][1]
	end := firstEnd
	for _, example := range examples[1:] {
		// A group assertion reaches earlier examples only across list separators.
		if strings.TrimSpace(text[end:example[0]]) != "、" ||
			(example[2] >= 0 && text[example[2]:example[3]] != proof.NarrowType) {
			break
		}
		end = example[1]
	}
	if end != firstEnd && !sourceRangeGroup.MatchString(text[end:]) {
		return false
	}
	if match := sourceRangePassed.FindStringIndex(text[end:]); match != nil {
		return sourceConditionOccurrence218(text, end+match[0], end+match[1])
	}
	match := sourceRangeMembership.FindStringSubmatchIndex(text[end:])
	if match == nil || !sourceConditionOccurrence218(text, end+match[0], end+match[1]) {
		return false
	}
	min, errMin := strconv.ParseInt(text[end+match[2]:end+match[3]], 10, 64)
	max, errMax := strconv.ParseInt(text[end+match[4]:end+match[5]], 10, 64)
	return errMin == nil && errMax == nil && min == proof.sourceGuard.Min && max == proof.sourceGuard.Max
}

func conversionTextBoundary(text string, from, to int) bool {
	part := func(c byte) bool {
		return c == '_' || '0' <= c && c <= '9' || 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z'
	}
	digit := func(c byte) bool { return '0' <= c && c <= '9' }
	if from >= 2 && text[from-1] == '.' && digit(text[from-2]) ||
		to+1 < len(text) && text[to] == '.' && digit(text[to+1]) {
		return false
	}
	return (from == 0 || !part(text[from-1])) && (to == len(text) || !part(text[to]))
}

func boundUntypedConversionExample(context, operator, target string) bool {
	if operator == "=" {
		return false
	}
	for _, match := range namedIntegerConversion.FindAllString(context, 16) {
		if match != target {
			return false
		}
	}
	return strings.Contains(context, target) || sourceConversionContext.MatchString(context) ||
		sourceConversionContext.MatchString(operator)
}

func recomputeSourceConversion(proof *ModularScopeProof220, input string) (int64, bool) {
	var bits uint64
	if proof.Parser == "ParseUint" {
		n, err := strconv.ParseUint(input, 10, proof.ParseBits)
		if err != nil {
			return 0, false
		}
		bits = n
	} else {
		n, err := strconv.ParseInt(input, 10, proof.ParseBits)
		if err != nil {
			return 0, false
		}
		bits = uint64(n)
	}
	narrowed := int64(bits % proof.Modulus)
	if strings.HasPrefix(proof.NarrowType, "int") && narrowed >= int64(proof.Modulus/2) {
		narrowed -= int64(proof.Modulus)
	}
	return narrowed, true
}
