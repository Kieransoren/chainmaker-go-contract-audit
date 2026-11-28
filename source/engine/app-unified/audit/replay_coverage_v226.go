package audit

import (
	"go/ast"
	"go/token"
)

const ReplayCoverageVersion226 = "business-replay/1.4"
const markerInputPolicy226 = "source-bound-string-marker-input/1.0"
const markerEmptyStatus226 = "EMPTY_MARKER_VALUE_ADMITTED_IN_BOUND_MODEL"
const markerNonemptyStatus226 = "DIRECT_STRING_MARKER_EXCLUDES_EMPTY_BEFORE_WRITE"
const emptyMarkerInputCause226 = "EMPTY_MARKER_INPUT_PATH"
const replayCoverageScope226 = "Checked marker-only writes are included. Direct immutable string-parameter markers require a source nonempty guard or a finite admitted empty-value countermodel. Fresh modeled reads and nil SDK errors do not prove external reachability, repeated exploitability, persistence/rollback or complete replay security."

const replayCoverageObligations226 = `For business-replay/1.4, a checked marker write is already a state effect: a second business write is NOT required. EMPTY_MARKER_INPUT_PATH binds a particular admitted empty string input and fresh modeled reads with nil SDK errors. State these actual input/error conditions; do not assert all input values permit duplicate success. A nonempty-value guard is evidence only when it occurs BEFORE the marker write. Prefer a nonempty constant marker while preserving accepted identifier/payload semantics, duplicate rejection before writes and every SDK error check. An identifier/payload expression is not inherently nonempty; an added identifier restriction is not an original source guard. GUARD_AND_MARKER_PRESENT establishes only the stated source pattern, not complete replay protection, transaction commit, atomicity or an executed fix. Keep unsupported flow unresolved. Cite exactly the check_id in evidence_ids and bind all source_causes/repair_actions. No extra business write should be introduced as a repair.`

func replayCoverageExpanded226(checks []BusinessCheck) bool {
	for _, c := range checks {
		if c.ToolVersion == ReplayCoverageVersion226 {
			return true
		}
	}
	return false
}

type MarkerInputPath226 struct {
	Policy         string            `json:"policy"`
	SourceDigest   string            `json:"source_digest"`
	Function       Evidence          `json:"function"`
	MarkerWrite    Evidence          `json:"marker_write"`
	ValueParameter string            `json:"value_parameter"`
	Status         string            `json:"status"`
	NonemptyGuard  *Evidence         `json:"nonempty_value_guard,omitempty"`
	AdmittedInputs map[string]string `json:"admitted_input_countermodel,omitempty"`
	Scope          string            `json:"scope"`
}

func boundReplayCheckVersion226(s Snapshot, c BusinessCheck) bool {
	version := c.ToolVersion
	if version == receiverReplayVersionR01 {
		return c.ReceiverR02 != nil && receiverBusinessCanonicalR02(s, c)
	}
	if version == replayDelegationVersion || version == nestedReplayVersion {
		return c.Delegation != nil && delegatedReplayCanonical(s, c)
	}
	if version != ReplayToolVersion && !(s.replayCoverage226 && version == ReplayCoverageVersion226) && !(s.replayMethods235 && version == ReplayMethodsVersion235) {
		return false
	}
	return c.ID == "b_"+Hash([]byte(version + "/" + s.Digest + "/replay/" + c.Function))[:32]
}

func markerAdvicePolicy226(c BusinessCheck) string {
	if c.ToolVersion == ReplayCoverageVersion226 {
		return "source-bound-nonempty-marker-advice/1.1"
	}
	return MarkerAdvicePolicy222
}

// Conditional source evaluation only: no source functions, SDK, compiler or
// network are invoked. Unknown expressions and changed/escaped parameters cannot
// establish a nonempty guarantee or an admitted empty countermodel.
func sourceMarkerInputPath226(s Snapshot, requirement ReplayRequirement, f factFunction, write *ast.CallExpr) *MarkerInputPath226 {
	if a := replayHelperFunctionR04(s, f); a != nil && s.Policy.Replays[f.decl.Name.Name] == requirement && write != nil && a.witness.MarkerKind == "identifier" && string(JSON(f.unit.evidence(write))) == string(JSON(a.root.unit.evidence(a.markerWrite))) {
		return replayHelperMarkerPathR04(a)
	}
	if !s.replayCoverage226 || !s.sdkPaths222 || write == nil || f.decl == nil || f.decl.Body == nil ||
		f.decl.Type.Params == nil || len(f.decl.Body.List) > 128 || !sourceFixPins217(s) || Hash(JSON(s.Manifest)) != s.Digest ||
		sdkCallName(write, f.unit.imports) != "PutState" || len(write.Args) != 3 || write.Ellipsis.IsValid() {
		return nil
	}
	params := map[string]*ast.Ident{}
	for _, field := range f.decl.Type.Params.List {
		typ, ok := field.Type.(*ast.Ident)
		if !ok || typ.Obj != nil || typ.Name != "string" {
			return nil
		}
		for _, id := range field.Names {
			if id.Obj == nil || id.Name == "_" || params[id.Name] != nil {
				return nil
			}
			params[id.Name] = id
		}
	}
	if len(params) == 0 || len(params) > 8 || params[requirement.Identifier] == nil {
		return nil
	}
	namespace, nok := literalString(write.Args[0])
	key, kok := write.Args[1].(*ast.Ident)
	value, vok := write.Args[2].(*ast.Ident)
	if !nok || namespace != requirement.Namespace || !kok || key.Obj != params[requirement.Identifier].Obj ||
		!vok || params[value.Name] == nil || value.Obj != params[value.Name].Obj {
		return nil
	}
	objects := map[*ast.Object]bool{}
	for _, id := range params {
		objects[id.Obj] = true
	}
	stable := true
	ast.Inspect(f.decl.Body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			stable = false
			return false
		}
		switch x := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && objects[id.Obj] {
					stable = false
				}
			}
		case *ast.IncDecStmt:
			if id, ok := x.X.(*ast.Ident); ok && objects[id.Obj] {
				stable = false
			}
		case *ast.UnaryExpr:
			if id, ok := x.X.(*ast.Ident); ok && x.Op == token.AND && objects[id.Obj] {
				stable = false
			}
		}
		return true
	})
	if !stable {
		return nil
	}
	path := &MarkerInputPath226{Policy: markerInputPolicy226, SourceDigest: s.Digest, Function: f.unit.evidence(f.decl), MarkerWrite: f.unit.evidence(write), ValueParameter: value.Name, Scope: replayCoverageScope226}
	if ValidateEvidence(s, path.Function) != nil || ValidateEvidence(s, path.MarkerWrite) != nil {
		return nil
	}
	partial := map[*ast.Object]markerValue222{value.Obj: {kind: "string", text: ""}}
	for _, stmt := range f.decl.Body.List {
		if stmt.Pos() >= write.Pos() {
			break
		}
		guard, ok := stmt.(*ast.IfStmt)
		if !ok || guard.Init != nil || guard.Else != nil || !returnsSDKError(guard.Body, f.unit.imports) {
			continue
		}
		references := false
		ast.Inspect(guard.Cond, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Obj == value.Obj {
				references = true
			}
			return true
		})
		budget := 64
		if result := markerEval222(guard.Cond, partial, &budget); references && result.kind == "bool" && result.boolean {
			evidence := f.unit.evidence(guard)
			path.NonemptyGuard = &evidence
			path.Status = markerNonemptyStatus226
			return path
		}
	}
	for _, identifier := range []string{"receipt1", ""} {
		for _, other := range []string{"", "payload"} {
			inputs := map[string]string{}
			for name := range params {
				inputs[name] = other
			}
			inputs[requirement.Identifier] = identifier
			inputs[value.Name] = ""
			if markerAdmitted222(f, params, inputs) {
				path.AdmittedInputs = inputs
				path.Status = markerEmptyStatus226
				return path
			}
		}
	}
	return nil
}

func sourceMarkerInputPathMatches226(s Snapshot, c BusinessCheck, f factFunction, write *ast.CallExpr) bool {
	if !s.replayCoverage226 || c.ToolVersion != ReplayCoverageVersion226 || c.MarkerInputPath226 == nil ||
		c.MarkerInputPath226.Status != markerEmptyStatus226 || string(JSON(f.unit.evidence(write))) != string(JSON(c.MarkerInputPath226.MarkerWrite)) {
		return false
	}
	actual := sourceMarkerInputPath226(s, c.Requirement, f, write)
	return actual != nil && string(JSON(actual)) == string(JSON(c.MarkerInputPath226))
}
