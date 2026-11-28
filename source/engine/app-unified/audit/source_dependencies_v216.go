package audit

import (
	"go/ast"
	"regexp"
	"sort"
	"strings"
)

const SourceDependencyPolicy216 = "conditional-source-sdk-dependency/1.0"

type SourceSDKDependency216 struct {
	Path222         *SDKSuccessPath222 `json:"source_necessary_success_path,omitempty"`
	ID              string             `json:"dependency_id"`
	Actor           string             `json:"actor"`
	Policy          string             `json:"policy"`
	SourceDigest    string             `json:"source_digest"`
	SDKStatus       string             `json:"sdk_reference_status"`
	SDKInterfaceSHA string             `json:"sdk_reference_sha256"`
	Helper          string             `json:"helper"`
	Caller          string             `json:"caller"`
	SDKMethod       string             `json:"sdk_method"`
	SDKAliases      []string           `json:"source_sdk_aliases"`
	HelperEvidence  Evidence           `json:"helper_evidence"`
	CallerEvidence  Evidence           `json:"caller_evidence"`
	WriteEvidence   Evidence           `json:"write_evidence"`
	ErrorGuard      Evidence           `json:"error_guard"`
	Success         Evidence           `json:"success_return"`
	Required        string             `json:"required_source_assumption"`
	Scope           string             `json:"scope"`
}
type SourceSDKEffectWitness216 struct {
	Actor        string                 `json:"actor"`
	Policy       string                 `json:"policy"`
	SourceDigest string                 `json:"source_digest"`
	Field        string                 `json:"effect_field"`
	Start        int                    `json:"effect_start_byte"`
	End          int                    `json:"effect_end_byte"`
	Quote        string                 `json:"effect_quote"`
	Check        string                 `json:"check"`
	Dependency   SourceSDKDependency216 `json:"source_dependency"`
	Scope        string                 `json:"scope"`
}

func sourceSDKDependency216(s Snapshot, f Finding) *SourceSDKDependency216 {
	if d := sourceSDKDependencyLegacy216(s, f); d != nil {
		return d
	}
	if d := helperSDKDependencyR06(s, f); d != nil {
		return d
	}
	return sourceSDKPathDependency222(s, f)
}

func sourceSDKDependencyLegacy216(s Snapshot, f Finding) *SourceSDKDependency216 {
	if !s.sourceDependencies216 || ValidateEvidence(s, f.Evidence) != nil {
		return nil
	}
	switch f.Category {
	case "CM-G01", "CM-G02", "CM-G03":
	default:
		return nil
	}
	ref := sdkReference(s)
	if (ref.Status != "DECLARED_VERSION_MATCH" && ref.Status != "REFERENCE_ONLY_UNDECLARED_SDK") || ref.Methods["PutState"] == "" {
		return nil
	}
	for _, file := range s.Manifest.Files {
		if Hash(file.Data) != file.SHA256 {
			return nil
		}
	}
	var x *flowIndex211
	if a := s.closedFlowAnalysis211; a != nil && a.SourceDigest == s.Digest {
		x = a.index
	}
	if x == nil {
		x = indexFlows211(s)
	}
	if x == nil {
		return nil
	}
	owners := []factFunction{}
	for _, fn := range x.ordered {
		e := fn.unit.evidence(fn.decl)
		if e.File == f.Evidence.File && e.Start <= f.Evidence.Start && f.Evidence.End <= e.End {
			owners = append(owners, fn)
		}
	}
	if len(owners) != 1 {
		return nil
	}
	owner := owners[0]
	if _, ok := stringParameter211(owner.decl); !ok || !stringResult211(owner.decl) || len(x.functions[owner.decl.Name.Name]) != 1 {
		return nil
	}
	var selected *SourceSDKDependency216
	for _, caller := range x.ordered {
		if _, _, ok := durableCaller211(caller, owner.decl.Name.Name, true); !ok {
			continue
		}
		if selected != nil {
			return nil
		}
		guard := caller.decl.Body.List[1].(*ast.IfStmt)
		init := guard.Init.(*ast.AssignStmt)
		call := init.Rhs[0].(*ast.CallExpr)
		aliases := []string{}
		for alias, path := range caller.unit.imports {
			if path == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
				aliases = append(aliases, alias)
			}
		}
		sort.Strings(aliases)
		d := SourceSDKDependency216{Actor: "HOST_CONDITIONAL_SDK_DEPENDENCY_VERIFIER", Policy: SourceDependencyPolicy216, SourceDigest: s.Digest, SDKStatus: ref.Status, SDKInterfaceSHA: ref.InterfaceSHA, Helper: owner.decl.Name.Name, Caller: caller.decl.Name.Name, SDKMethod: "PutState", SDKAliases: aliases, HelperEvidence: owner.unit.evidence(owner.decl), CallerEvidence: caller.unit.evidence(caller.decl), WriteEvidence: caller.unit.evidence(call), ErrorGuard: caller.unit.evidence(guard), Success: caller.unit.evidence(caller.decl.Body.List[2]), Required: "The helper returns normally and the shown PutState call returns error==nil before the shown sdk.Success source return.", Scope: "Strict three-statement caller with an ordinary string helper result, canonical SDK write, exact local error rejection and Success of that value. Helper termination and all call/return behavior are explicit assumptions. Reference-only undeclared SDK remains reference-only; no forged declared version, helper purity/whole-program typing, actual SDK outcome, ledger application/commit/rollback or deployed reachability proof."}
		if s.sourceFixes217 {
			d.Policy = SourceDependencyPolicy217
		}
		for _, e := range []Evidence{d.HelperEvidence, d.CallerEvidence, d.WriteEvidence, d.ErrorGuard, d.Success} {
			if ValidateEvidence(s, e) != nil {
				return nil
			}
		}
		d.ID = "sd_" + Hash(JSON(d))[:32]
		selected = &d
	}
	return selected
}

func sourceSDKSuccessSpecified216(text string, d SourceSDKDependency216) (bool, bool) {
	if d.Path222 != nil {
		normalized, ok := normalizedSDKPathProse222(text, d)
		if !ok {
			return false, false
		}
		return sourceSDKSuccessLegacy216(normalized, d)
	}
	if d.Policy == SourceDependencyPolicy217 {
		return sourceSDKSuccessSpecified217(text, d)
	}
	return sourceSDKSuccessLegacy216(text, d)
}

func sourceSDKSuccessLegacy216(text string, d SourceSDKDependency216) (bool, bool) {
	positive, denied := false, false
	if len(text) > 8192 {
		return false, false
	}
	for _, loc := range sdkOutcomeTerm207.FindAllStringSubmatchIndex(text, 32) {
		target := strings.TrimSuffix(text[loc[2]:loc[3]], "()")
		if target != d.SDKMethod && !genericSDKTarget207.MatchString(strings.NewReplacer(" ", "", "\t", "").Replace(target)) {
			continue
		}
		qualifier := dottedOutcomeQualifier207.FindString(text[:loc[0]])
		if qualifier != "" {
			q := strings.NewReplacer(" ", "", "\t", "").Replace(qualifier)
			valid := false
			for _, a := range d.SDKAliases {
				valid = valid || q == a+".Instance."
			}
			if target != d.SDKMethod || !valid {
				continue
			}
		}
		if critic, negated := quotedCriticismScope207(text, loc[0], loc[1]); critic && !negated {
			continue
		}
		if critic, negated := quotedObservationCriticism215(text, loc[0], loc[1]); critic && !negated {
			continue
		}
		outcome := strings.NewReplacer(" ", "", "\t", "").Replace(text[loc[4]:loc[5]])
		success := outcome == "成功" || strings.HasPrefix(outcome, "返回nil") || strings.Contains(outcome, "==nil")
		if !success {
			continue
		}
		negative := immediateNegation207(text[:loc[0]])
		after := strings.TrimLeft(text[loc[1]:], "`\"”」 \t")
		negative = negative || outcomePostDenial207.MatchString(after)
		uncertain := uncertainOutcomePrefix207.MatchString(text[:loc[0]])
		denied = denied || negative
		positive = positive || !negative && !uncertain
	}
	return positive, denied
}

var sourceWriteEffect216 = regexp.MustCompile(`被(?:写入|持久化)|(?:既被|既经|随后)[^。；;\n]{0,140}(?:PutState|持久化|写入)|(?:该值|拼接值|结果值)[^。；;\n]{0,48}(?:PutState|写入)[^。；;\n]{0,100}(?:Success|成功响应|作为响应返回|并返回)|持久化(?:状态|值)?(?:与|和)返回值`)
var sourceEffectNegation216 = regexp.MustCompile(`(?:未|并未|未曾|没有)[ \t]*$`)
var sourceEffectHedge216 = regexp.MustCompile(`(?:可能|也许|或许|未必|不一定|未|并未|没有)[ \t]*(?:被)?(?:PutState|写入|持久化)`)

func sourceSDKEffectWitnesses216(s Snapshot, f Finding, basis string) []SourceSDKEffectWitness216 {
	if !s.sourceDependencies216 || len(f.Preconditions) > 8192 {
		return nil
	}
	// Preconditions may contain effect claims as well as assumptions. Bind and
	// check those claims exactly like reason/basis; the field name is not proof
	// that a checked SDK write returned nil or that a transaction was committed.
	fields := []struct{ name, text string }{{"reason", f.Reason}, {"basis", basis}, {"preconditions", f.Preconditions}}
	pattern := sourceWriteEffect216
	if s.sdkPaths222 {
		pattern = sourceWriteEffect222
	}
	relevant := false
	for _, v := range fields {
		relevant = relevant || len(v.text) <= 8192 && pattern.MatchString(v.text)
	}
	if !relevant {
		return nil
	}
	d := sourceSDKDependency216(s, f)
	if d == nil {
		return nil
	}
	// An explicitly assumed applied-then-error path is distinct from the shown
	// Success path. It never supplies observed persistence or a nil-error proof.
	if assumedSDKScenario222(s, f) != nil && !sourceClaimsSuccess222(f.Reason) && !sourceClaimsSuccess222(basis) && !sourceClaimsSuccess222(f.Preconditions) {
		return nil
	}
	positive, denied := sourceSDKSuccessSpecified216(f.Preconditions, *d)
	if positive && !denied {
		return nil
	}
	out := []SourceSDKEffectWitness216{}
	policy := SourceDependencyPolicy216
	if d.Path222 != nil {
		policy = SDKSuccessPathPolicy222
	}
	for _, field := range fields {
		if len(field.text) > 8192 {
			continue
		}
		for _, m := range pattern.FindAllStringIndex(field.text, 16) {
			if s.sdkPaths222 {
				if critic, denied := quotedCriticismScope207(field.text, m[0], m[1]); critic && !denied {
					continue
				}
			}
			if excludedOccurrence190(field.text, m[0], m[1]) || quotedNonAdvice193(field.text, m[0], m[1]) {
				continue
			}
			if !runtimeTextAssertedForSource215(Snapshot{runtimePolarity215: true}, field.text, m[0], m[1]) || sourceEffectNegation216.MatchString(field.text[:m[0]]) || sourceEffectHedge216.MatchString(field.text[m[0]:m[1]]) {
				continue
			}
			prefix := field.text[:m[0]]
			if uncertainEffect211.MatchString(prefix) {
				continue
			}
			tail := field.text[m[1]:]
			if strings.HasPrefix(tail, "候选") {
				continue
			}
			code := "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_UNSPECIFIED"
			if denied {
				code = "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_DENIED"
			}
			out = append(out, SourceSDKEffectWitness216{Actor: "HOST_SOURCE_EFFECT_DEPENDENCY_REVIEWER", Policy: policy, SourceDigest: s.Digest, Field: field.name, Start: m[0], End: m[1], Quote: field.text[m[0]:m[1]], Check: code, Dependency: *d, Scope: "The final model effect wording needs the actual checked write's nil-error assumption in its preconditions. A write attempt/candidate is distinct. This is a conditional source dependency, not a performed transaction, a statement that errors imply no application, or whole-prose/fix approval."})
		}
	}
	return out
}
func sourceSDKDependencyFailures216(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	if failures := assumedSDKScenarioFailures222(s, f, basis); len(failures) > 0 {
		return failures
	}
	w := sourceSDKEffectWitnesses216(s, f, basis)
	if len(w) == 0 {
		return nil
	}
	return []RepairFieldFailure{{Field: "preconditions", Check: w[0].Check, Text: f.Preconditions}}
}
