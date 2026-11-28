package audit

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"regexp"
)

const markerReplacementPolicy231 = "source-bound-marker-replacement/1.0"
const markerReplacementScope231 = "The left operand is the exact canonical original marker write, not a proposed new write. The adjacent asserted replacement targets the same SDK callee, namespace and identifier with a source-domain-proved nonempty value. The target and every other proposed write still undergo normal advice checks. Specific bounded syntax only; no arbitrary prose, patch execution, whole-contract or chain safety proof."

type MarkerProseSpan231 struct {
	Start int    `json:"start_byte"`
	End   int    `json:"end_byte"`
	Quote string `json:"quote"`
}
type MarkerReplacement231 struct {
	Policy           string             `json:"policy"`
	SourceDigest     string             `json:"source_digest"`
	CheckID          string             `json:"check_id"`
	SuggestionDigest string             `json:"suggestion_digest"`
	SourceSpan       MarkerProseSpan231 `json:"source_operand"`
	TargetSpan       MarkerProseSpan231 `json:"target_operand"`
	OriginalWrite    Evidence           `json:"original_source_write"`
	TargetValue      string             `json:"target_value_expression"`
	MinimumLength    int                `json:"target_minimum_length_in_source_domain"`
	Scope            string             `json:"scope"`
}

var replacementChineseIntro231 = regexp.MustCompile("(?:将|把)[ \\t`\"“]*$")
var replacementChineseBetween231 = regexp.MustCompile("^[ \\t`\"”]*(?:替换为|替换成|改为|改成)[ \\t`\"“]*$")
var replacementEnglishIntro231 = regexp.MustCompile("(?i)\\breplace[ \\t`\"]*$")
var replacementEnglishBetween231 = regexp.MustCompile("(?i)^[ \\t`\"]*(?:with|by)[ \\t`\"]*$")

func canonicalMarkerExpr231(e ast.Expr) string {
	var b bytes.Buffer
	if format.Node(&b, token.NewFileSet(), e) != nil {
		return ""
	}
	return b.String()
}

func sourceMarkerReplacement231(s Snapshot, c BusinessCheck, f factFunction, old *ast.CallExpr, start, end int, text string, domain *MarkerInputDomain222) *MarkerReplacement231 {
	if !s.businessMarkerReplacement231 || len(text) > 7200 || start < 0 || start >= end || end > len(text) || domain == nil || old == nil {
		return nil
	}
	actualDomain := markerInputDomain222(s, c, f)
	if actualDomain == nil || string(JSON(actualDomain)) != string(JSON(domain)) {
		return nil
	}
	source, params, ok := markerSource222(s, c, f)
	if !ok || canonicalMarkerExpr231(old) == "" || canonicalMarkerExpr231(old) != canonicalMarkerExpr231(source) {
		return nil
	}
	sourceEvidence := f.unit.evidence(source)
	if ValidateEvidence(s, sourceEvidence) != nil {
		return nil
	}
	intro := replacementChineseIntro231.FindStringIndex(text[:start])
	between := replacementChineseBetween231
	if intro == nil {
		intro = replacementEnglishIntro231.FindStringIndex(text[:start])
		between = replacementEnglishBetween231
	}
	if intro == nil || !assertedBusinessSpan227(text, intro[0], end) || businessOutcomeDenied227(afterBoundary215(text[:intro[0]], "。；;\n，,")) || inputNegatedEnglish230.MatchString(afterBoundary215(text[:intro[0]], "。；;\n，,")) {
		return nil
	}
	next := proseCallStart217.FindStringIndex(text[end:])
	if next == nil {
		return nil
	}
	targetStart := end + next[0]
	if targetStart-end > 96 || !between.MatchString(text[end:targetStart]) {
		return nil
	}
	targetEnd, ok := proseCallEnd217(text, targetStart)
	if !ok || targetEnd > len(text) || !markerAdviceAsserted222(text, targetStart, targetEnd) {
		return nil
	}
	parsed, e := parser.ParseExpr(text[targetStart:targetEnd])
	if e != nil {
		return nil
	}
	target, ok := parsed.(*ast.CallExpr)
	if !ok || len(target.Args) != 3 || target.Ellipsis.IsValid() || canonicalMarkerExpr231(target.Fun) != canonicalMarkerExpr231(source.Fun) || sdkCallName(target, f.unit.imports) != "PutState" {
		return nil
	}
	namespace, nok := literalString(unparen217(target.Args[0]))
	identifier, iok := unparen217(target.Args[1]).(*ast.Ident)
	if !nok || namespace != c.Requirement.Namespace || !iok || identifier.Name != replayIdentifierNameR04(c) {
		return nil
	}
	budget := 64
	minimum, proved := markerLength222(target.Args[2], params, replayIdentifierNameR04(c), domain.NonemptyGuard != nil, &budget)
	if !proved || minimum <= 0 {
		return nil
	}
	return &MarkerReplacement231{markerReplacementPolicy231, s.Digest, c.ID, Hash([]byte(text)), MarkerProseSpan231{start, end, text[start:end]}, MarkerProseSpan231{targetStart, targetEnd, text[targetStart:targetEnd]}, sourceEvidence, canonicalMarkerExpr231(target.Args[2]), minimum, markerReplacementScope231}
}
