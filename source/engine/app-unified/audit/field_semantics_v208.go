package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"sort"
	"strings"
)

type SourceOrderWitness208 struct {
	Actor        string           `json:"actor"`
	SourceDigest string           `json:"source_digest"`
	TraceID      string           `json:"trace_id"`
	TraceSHA     string           `json:"trace_sha256"`
	Field        string           `json:"field"`
	Start        int              `json:"claim_start_byte"`
	End          int              `json:"claim_end_byte"`
	Claim        string           `json:"claim"`
	Earlier      ResponseEvent189 `json:"source_earlier_event"`
	Later        ResponseEvent189 `json:"source_later_event"`
	Check        string           `json:"check"`
	Scope        string           `json:"scope"`
}

type NativeAdviceDomainWitness208 struct {
	Actor             string       `json:"actor"`
	SourceDigest      string       `json:"source_digest"`
	TraceID           string       `json:"trace_id"`
	TraceSHA          string       `json:"trace_sha256"`
	SDKInterfaceSHA   string       `json:"sdk_interface_sha256"`
	Field             string       `json:"field"`
	Start             int          `json:"claim_start_byte"`
	End               int          `json:"claim_end_byte"`
	Claim             string       `json:"claim"`
	Removed           Evidence     `json:"removed_increment_evidence"`
	RetainedGuardCase TransferCase `json:"delete_only_repair_case"`
	Check             string       `json:"check"`
	Scope             string       `json:"scope"`
}

func fieldSemanticsEnabled208(s Snapshot) bool {
	return s.fieldSemantics208 && outcomeScopesEnabled207(s)
}

func sourceParameter208(s Snapshot, caller, parameter string) bool {
	count := 0
	bound := false
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		tree, err := parser.ParseFile(token.NewFileSet(), file.Path, file.Data, 0)
		if err != nil {
			return false
		}
		for _, decl := range tree.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != caller {
				continue
			}
			count++
			for _, field := range fn.Type.Params.List {
				typ, ok := field.Type.(*ast.Ident)
				if !ok || typ.Name != "string" {
					continue
				}
				for _, name := range field.Names {
					bound = bound || name.Name == parameter
				}
			}
		}
	}
	return count == 1 && bound
}

var narrativeWrite208 = regexp.MustCompile(`(?:写入|持久化到?)(?:账本|链上状态)`)

// These extra mentions require one actual assignment and one actual SDK write.
// A pronoun is bound only when that exact source global is named in this clause.
// They compare the source ordinals, not lexical variable names or another report.
func sourceOrderWitnesses208(s Snapshot, f Finding, basis string) []SourceOrderWitness208 {
	if !fieldSemanticsEnabled208(s) {
		return nil
	}
	flows := map[string]bool{}
	for _, flow := range responsePayloadsForFinding(s, f) {
		flows[flow.ID] = true
	}
	var out []SourceOrderWitness208
	for _, trace := range SourceResponseEvents(s) {
		if !flows[trace.FlowID] || trace.SourceDigest != s.Digest {
			continue
		}
		var assignment, write ResponseEvent189
		assigns, writes := 0, 0
		valid := true
		for _, event := range trace.Events {
			valid = valid && ValidateEvidence(s, event.Evidence) == nil
			if event.Kind == "GLOBAL_ASSIGN" {
				assigns++
				assignment = event
			}
			if event.Kind == "SDK_WRITE_ATTEMPT" {
				writes++
				write = event
			}
		}
		if !valid || assigns != 1 || writes != 1 || !sourceParameter208(s, trace.Caller, assignment.RHS) {
			continue
		}
		target := regexp.QuoteMeta(assignment.Target)
		rhs := regexp.QuoteMeta(assignment.RHS)
		assignPattern := regexp.MustCompile(`(?:用|使用|把|将)[ \t]*(?:本次输入|当前输入|本次入参|当前入参|` + rhs + `)[ \t]*(?:覆盖|赋回|写回)[ \t]*(?:(?:包级)?(?:变量)?` + target + `|该变量|此变量)`)
		targetPattern := regexp.MustCompile(`\b` + target + `\b`)
		for _, field := range []struct{ name, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis}} {
			if len(field.text) > 8192 {
				continue
			}
			mentions := []eventMention189{}
			for _, loc := range narrativeWrite208.FindAllStringIndex(field.text, -1) {
				mentions = append(mentions, eventMention189{loc[0], loc[1], write.Ordinal})
			}
			for _, loc := range assignPattern.FindAllStringIndex(field.text, -1) {
				prefix := field.text[:loc[0]]
				if cut := strings.LastIndexAny(prefix, "。；;\n"); cut >= 0 {
					prefix = prefix[cut:]
				}
				if len(prefix) > 1024 {
					prefix = prefix[len(prefix)-1024:]
				}
				if !strings.Contains(field.text[loc[0]:loc[1]], assignment.Target) && !targetPattern.MatchString(prefix) {
					continue
				}
				mentions = append(mentions, eventMention189{loc[0], loc[1], assignment.Ordinal})
			}
			sort.Slice(mentions, func(i, j int) bool { return mentions[i].start < mentions[j].start })
			for i := 1; i < len(mentions); i++ {
				a, b := mentions[i-1], mentions[i]
				if a.end > b.start || a.ordinal == b.ordinal || !eventOrderFromMentions189(field.text, []eventMention189{a, b}) || quotedAttributedCriticism207(field.text, a.start, b.end) {
					continue
				}
				earlier, later := assignment, write
				if earlier.Ordinal > later.Ordinal {
					earlier, later = later, earlier
				}
				out = append(out, SourceOrderWitness208{Actor: "HOST_SOURCE_EVENT_VERIFIER", SourceDigest: s.Digest, TraceID: trace.ID, TraceSHA: Hash(JSON(trace)), Field: field.name, Start: a.start, End: b.end, Claim: field.text[a.start:b.end], Earlier: earlier, Later: later, Check: "SOURCE_STATEMENT_ORDER_CONTRADICTED", Scope: "A bounded narrative assertion contradicts two uniquely bound AST event ordinals in this field. Correct basis does not repair another field. This is source order, not SDK success, ledger effect, runtime or patch execution."})
			}
		}
	}
	return out
}

func localAdviceClause208(text string, start int) string {
	prefix := text[:start]
	if cut := strings.LastIndexAny(prefix, "。；;\n"); cut >= 0 {
		prefix = prefix[cut:]
	}
	return prefix
}

// A finite local denial, including explicit double-denial controls.
func adviceDenial208(prefix string) bool {
	if cut := strings.LastIndexAny(prefix, "，,。；;\n"); cut >= 0 {
		prefix = prefix[cut:]
	}
	closest := -1
	for _, word := range []string{"不要", "不应", "不得", "不能", "无需", "不必", "不在", "不会", "不"} {
		if at := strings.LastIndex(prefix, word); at > closest {
			closest = at
		}
	}
	if closest < 0 || len(prefix)-closest > 48 {
		return false
	}
	for _, double := range []string{"不是", "并非", "不能说", "不要"} {
		if strings.HasSuffix(prefix[:closest], double) {
			return false
		}
	}
	return true
}

func nativeAdviceDomainWitnesses208(s Snapshot, f Finding, basis string) []NativeAdviceDomainWitness208 {
	if !fieldSemanticsEnabled208(s) || len(s.Policy.Numeric) > 0 {
		return nil
	}
	trace := boundNativeClaimTrace203(s, f)
	if trace == nil || trace.kernel == nil {
		return nil
	}
	symbol := regexp.QuoteMeta(trace.Symbols["A0"])
	deletePattern := regexp.MustCompile(`(?:删除|移除|去掉)[ \t]*[\x60]?[ \t]*` + symbol + `[ \t]*\+\+`)
	guardPattern := regexp.MustCompile(`(?:A0|` + symbol + `)[ \t]*==[ \t]*(?:math\.)?MaxInt\b[^。；;\n]{0,96}?(?:拒绝|返回[ \t]*(?:[A-Za-z_][A-Za-z0-9_]*\.Error|错误))`)
	var out []NativeAdviceDomainWitness208
	// Suggestions are proposed changes; a basis quote is not an executable change.
	text := f.Suggestion
	if len(text) > 8192 {
		return nil
	}
	deletion := -1
	for _, loc := range deletePattern.FindAllStringIndex(text, -1) {
		if !negatedEventClause189(text, loc[0], loc[1]) && !quotedAttributedCriticism207(text, loc[0], loc[1]) {
			deletion = loc[1]
			break
		}
	}
	if deletion < 0 {
		return nil
	}
	for _, loc := range guardPattern.FindAllStringIndex(text, -1) {
		if loc[0] < deletion {
			continue
		}
		if loc[0] > 0 {
			c := text[loc[0]-1]
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' {
				continue
			}
		}
		prefix := localAdviceClause208(text, loc[0])
		verb := strings.LastIndex(text[loc[0]:loc[1]], "拒绝")
		if verb < 0 {
			verb = strings.LastIndex(text[loc[0]:loc[1]], "返回")
		}
		if verb >= 0 && adviceDenial208(text[loc[0]:loc[0]+verb]) {
			continue
		}
		if adviceDenial208(prefix) || regexp.MustCompile(`(?:若|如果|仅当)[^。；;]{0,40}(?:业务批准|业务(?:方)?同意|保留自增|保留[^。；;]{0,8}\+\+)`).MatchString(prefix) || quotedAttributedCriticism207(text, loc[0], loc[1]) {
			continue
		}
		for _, bits := range []int{32, 64} {
			_, high := signedBounds(bits)
			sample := trace.kernel.evaluate(bits, high.String(), "0", high.String(), false)
			if !sample.Parsed || !sample.Allows || sample.Wrap || sample.FromAfter != "0" || sample.ToAfter != sample.Amount || sample.TotalBefore != sample.TotalAfter {
				continue
			}
			out = append(out, NativeAdviceDomainWitness208{Actor: "HOST_DELETE_ONLY_REPAIR_DOMAIN_VERIFIER", SourceDigest: s.Digest, TraceID: trace.ID, TraceSHA: Hash(JSON(trace)), SDKInterfaceSHA: sdkReference(s).InterfaceSHA, Field: "suggestion", Start: loc[0], End: loc[1], Claim: text[loc[0]:loc[1]], Removed: trace.Stages[0].Evidence, RetainedGuardCase: sample, Check: "ADVICE_REJECTS_DELETE_INCREMENT_ALLOWED_INPUT", Scope: "With exactly the bound increment removed and every original guard retained, this distinct-account input passes those guards, transfers the supplied amount without wrap and conserves the sum. The proposed additional MaxInt rejection excludes it. This is a conditional source counterexample, not external policy approval, actual SDK effects, whole-patch execution or proof of arbitrary prose."})
		}
	}
	return out
}

func fieldSemanticFailures208(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	var out []RepairFieldFailure
	for _, w := range sourceOrderWitnesses208(s, f, basis) {
		out = append(out, RepairFieldFailure{w.Field, w.Check, w.Claim})
	}
	for _, w := range nativeAdviceDomainWitnesses208(s, f, basis) {
		if len(out) == 0 || out[len(out)-1].Field != w.Field || out[len(out)-1].Check != w.Check || out[len(out)-1].Text != w.Claim {
			out = append(out, RepairFieldFailure{w.Field, w.Check, w.Claim})
		}
	}
	return out
}
