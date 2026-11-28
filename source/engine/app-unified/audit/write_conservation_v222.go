package audit

import (
	"go/ast"
	"go/token"
	"math/big"
	"regexp"
	"strings"
)

const WriteConservationPolicy222 = "source-bound-partial-write-conservation/1.0"

type PartialWriteCase222 struct {
	Bits            int    `json:"int_bits"`
	From            string `json:"sender_initial"`
	To              string `json:"receiver_initial"`
	Amount          string `json:"amount"`
	SenderApplied   bool   `json:"sender_applied"`
	ReceiverApplied bool   `json:"receiver_applied"`
	Before          string `json:"unique_key_total_before"`
	After           string `json:"unique_key_total_after"`
	Observed        bool   `json:"observed"`
}
type ConservationWrite222 struct {
	Role           string   `json:"role"`
	Evidence       Evidence `json:"call"`
	DiscardedError bool     `json:"error_discarded"`
}
type WriteConservation222 struct {
	ID                        string                 `json:"fact_id"`
	ZeroCountermodelAvailable bool                   `json:"zero_countermodel_available"`
	Policy                    string                 `json:"policy"`
	SourceDigest              string                 `json:"source_digest"`
	Owner                     Evidence               `json:"function"`
	Finding                   Evidence               `json:"finding_evidence"`
	Amount                    string                 `json:"amount_symbol"`
	Writes                    []ConservationWrite222 `json:"writes"`
	Guards                    []Evidence             `json:"source_observations"`
	ZeroIdentity              string                 `json:"zero_amount_numeric_identity"`
	Cases                     []PartialWriteCase222  `json:"cases"`
	Scope                     string                 `json:"scope"`
}

const partialWriteScope222 = "Closed source subset: parsed native int balances, same supplied amount subtracted/added, unchanged keys, exactly two matched SDK writes and literal Success. Examples condition on successful reads/parses, source guards, both calls reached and the explicit application mask; application is assumed, not inferred from an error or observed. Zero preserves numeric balances under every mask. No source/patch execution, chain reachability/commit/rollback, byte-string identity, arbitrary business or prose proof. Positive examples are finite, not a universal no-wrap claim."

// Reuse the strict transfer prefix/guard/update parser. Only the write matcher
// additionally admits a literal blank-identifier error discard, preserving its
// evidence. Original transfer facts and required claim IDs are unchanged.
func partialTransferWrite222(m *transferMatch, fromKey, toKey *ast.Ident) (ConservationWrite222, bool) {
	stmt := m.current()
	assign, ok := stmt.(*ast.AssignStmt)
	if g, yes := stmt.(*ast.IfStmt); yes {
		assign, ok = g.Init.(*ast.AssignStmt)
	}
	if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
		return ConservationWrite222{}, false
	}
	call, ok := assign.Rhs[0].(*ast.CallExpr)
	if !ok {
		return ConservationWrite222{}, false
	}
	id, ok := assign.Lhs[0].(*ast.Ident)
	if !ok {
		return ConservationWrite222{}, false
	}
	if id.Name != "_" {
		role, ok := m.write(fromKey, toKey)
		return ConservationWrite222{Role: role, Evidence: m.u.evidence(call)}, ok
	}
	if _, top := stmt.(*ast.AssignStmt); !top || assign.Tok != token.ASSIGN || sdkCallName(call, m.u.imports) != "PutStateFromKey" || len(call.Args) != 2 || call.Ellipsis.IsValid() {
		return ConservationWrite222{}, false
	}
	role := ""
	var value *ast.Ident
	if boundID(call.Args[0], fromKey) {
		role = "sender"
		value = m.from
	} else if boundID(call.Args[0], toKey) {
		role = "receiver"
		value = m.to
	} else {
		return ConservationWrite222{}, false
	}
	format, ok := call.Args[1].(*ast.CallExpr)
	if !ok || !stdCall(format, m.u.imports, "strconv", "Itoa") || len(format.Args) != 1 || !boundID(format.Args[0], value) || format.Ellipsis.IsValid() {
		return ConservationWrite222{}, false
	}
	e := m.u.evidence(call)
	m.observations = append(m.observations, e)
	m.pos++
	return ConservationWrite222{Role: role, Evidence: e, DiscardedError: true}, true
}

func writeConservationProof222(s Snapshot, f Finding) *WriteConservation222 {
	if !s.sdkPaths222 || f.Category != "CM-G04" || s.sdkPathIndex222 == nil || s.sdkPathIndex222.digest != s.Digest || !sourceFixPins217(s) || Hash(JSON(s.Manifest)) != s.Digest || ValidateEvidence(s, f.Evidence) != nil || sdkReference(s).Status != "DECLARED_VERSION_MATCH" {
		return nil
	}
	index := s.sdkPathIndex222
	var selected factFunction
	count := 0
	units := []*factUnit{}
	seen := map[*factUnit]bool{}
	for _, fn := range index.functions {
		if !seen[fn.unit] {
			units = append(units, fn.unit)
			seen[fn.unit] = true
		}
		e := fn.unit.evidence(fn.decl)
		if e.File == f.Evidence.File && e.Start <= f.Evidence.Start && f.Evidence.End <= e.End {
			selected = fn
			count++
		}
	}
	if count != 1 || selected.decl.Body == nil || selected.decl.Type.Params == nil || len(selected.decl.Type.Params.List) != 0 || len(selected.decl.Body.List) > 80 || selected.decl.Type.TypeParams != nil || !replayEntryFound(units, selected.decl) {
		return nil
	}
	for _, fn := range index.functions {
		if fn.decl != selected.decl && fn.decl.Name.Name == selected.decl.Name.Name {
			return nil
		}
	}
	m := &transferMatch{u: selected.unit, f: selected.decl, keys: map[*ast.Object]string{}, errors: map[*ast.Object]bool{}, kernel: &transferKernel{}}
	if _, ok := m.prefix(); !ok || !m.guards() {
		return nil
	}
	from, fromKey, ok := m.balance()
	if !ok {
		return nil
	}
	m.from = from
	if !m.guards() {
		return nil
	}
	to, toKey, ok := m.balance()
	if !ok || from.Obj == to.Obj || fromKey.Obj == toKey.Obj {
		return nil
	}
	m.to = to
	if !m.guards() || !m.update(from, token.SUB_ASSIGN) || !m.update(to, token.ADD_ASSIGN) {
		return nil
	}
	a, ok := partialTransferWrite222(m, fromKey, toKey)
	if !ok {
		return nil
	}
	b, ok := partialTransferWrite222(m, fromKey, toKey)
	if !ok || a.Role == b.Role || !m.success() {
		return nil
	}
	boundDiscard := false
	for _, w := range []ConservationWrite222{a, b} {
		if w.DiscardedError && w.Evidence.File == f.Evidence.File && f.Evidence.Start <= w.Evidence.Start && w.Evidence.End <= f.Evidence.End {
			boundDiscard = true
		}
	}
	if !boundDiscard {
		return nil
	}
	m.kernel.writeOrder = []string{a.Role, b.Role}
	m.kernel.keysAlwaysAlias = m.keys[fromKey.Obj] == m.keys[toKey.Obj]
	p := &WriteConservation222{Policy: WriteConservationPolicy222, SourceDigest: s.Digest, Owner: selected.unit.evidence(selected.decl), Finding: f.Evidence, Amount: m.amount.Name, Writes: []ConservationWrite222{a, b}, Guards: m.observations, ZeroIdentity: "For parsed native ints, S-0=S and T+0=T. Applying neither, either or both unchanged numeric balances leaves the unique-key sum unchanged.", Scope: partialWriteScope222}
	for _, bits := range []int{32, 64} {
		for _, amount := range []string{"0", "7"} {
			r := m.kernel.evaluate(bits, "20", "40", amount, false)
			if !r.Allows || r.Wrap {
				continue
			}
			for mask := 0; mask < 4; mask++ {
				from, to := "20", "40"
				if mask&1 != 0 {
					from = r.FromAfter
				}
				if mask&2 != 0 {
					to = r.ToAfter
				}
				a, _ := new(big.Int).SetString(from, 10)
				b, _ := new(big.Int).SetString(to, 10)
				p.Cases = append(p.Cases, PartialWriteCase222{Bits: bits, From: "20", To: "40", Amount: amount, SenderApplied: mask&1 != 0, ReceiverApplied: mask&2 != 0, Before: r.TotalBefore, After: new(big.Int).Add(a, b).String()})
			}
		}
	}
	p.ID = "wc_" + Hash([]byte(WriteConservationPolicy222 + "\x00" + s.Digest + "\x00" + string(JSON(f.Evidence))))[:32]
	for _, c := range p.Cases {
		if c.Amount == "0" {
			p.ZeroCountermodelAvailable = true
			break
		}
	}
	return p
}

var conservationAssertion222 = regexp.MustCompile(`(?:破坏|违反|导致|造成)[^。；;\n]{0,100}?(?:守恒(?:语义)?|保持唯一键总和)|(?:唯一键总和|总量|总额)[^。；;\n]{0,16}(?:不守恒|增加|减少|改变|变化|不相等)`)
var conservationNegation222 = regexp.MustCompile(`(?:并非|不是|不能说|不能认为|不应|不得|不要|避免|不|未|没有|不会)[ \t]*$`)
var conservationUncertainty222 = regexp.MustCompile(`(?:可能|也许|未必|不一定|不能证明|不能说明)[ \t]*$`)

func conservationAsserted222(text string, start, end int) bool {
	if critic, negated := quotedCriticismScope207(text, start, end); critic {
		return negated
	}
	prefix := strings.TrimRight(text[:start], " \t`\"“")
	negative := false
	for i := 0; i < 8; i++ {
		loc := conservationNegation222.FindStringIndex(prefix)
		if loc == nil {
			break
		}
		negative = !negative
		prefix = strings.TrimRight(prefix[:loc[0]], " \t")
	}
	if negative {
		return false
	}
	if loc := conservationUncertainty222.FindStringIndex(prefix); loc != nil && !criticismNegated215(prefix[:loc[0]]) {
		return false
	}
	// A nearby existential/uncertain target inside the matched wording is not
	// an assertion that every nonnegative transfer breaks conservation.
	segment := text[start:end]
	if strings.Contains(segment, "可能破坏") || strings.Contains(segment, "不一定破坏") {
		return false
	}
	return true
}
func nonzeroTransferScope222(text, amount string) bool {
	p := regexp.MustCompile(regexp.QuoteMeta(amount) + `[ \t]*(?:>|!=|≠)[ \t]*0|(?:金额|` + regexp.QuoteMeta(amount) + `)[ \t]*(?:非零|为正|大于零)`)
	for _, loc := range p.FindAllStringIndex(text, -1) {
		if immediateNegation207(text[:loc[0]]) {
			continue
		}
		if critic, negated := quotedCriticismScope207(text, loc[0], loc[1]); critic && !negated {
			continue
		}
		return true
	}
	return false
}
func writeConservationWitnesses222(s Snapshot, f Finding, basis string) []SDKErrorEffectWitness211 {
	p := writeConservationProof222(s, f)
	if p == nil {
		return nil
	}
	zeroAllowed := false
	for _, c := range p.Cases {
		if c.Amount == "0" {
			zeroAllowed = true
			break
		}
	}
	if !zeroAllowed {
		return nil
	}
	out := []SDKErrorEffectWitness211{}
	for _, v := range []struct{ field, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"suggestion", f.Suggestion}, {"basis", basis}} {
		if len(v.text) > 8192 {
			continue
		}
		for _, loc := range conservationAssertion222.FindAllStringIndex(v.text, 32) {
			if !conservationAsserted222(v.text, loc[0], loc[1]) {
				continue
			}
			clause := afterBoundary215(v.text[:loc[1]], "。；;\n")
			zeroExplicit := regexp.MustCompile(regexp.QuoteMeta(p.Amount) + `[ \t]*={1,2}[ \t]*0|零金额|金额为零`).MatchString(clause)
			if !zeroExplicit && (nonzeroTransferScope222(f.Preconditions, p.Amount) || nonzeroTransferScope222(clause, p.Amount)) {
				continue
			}
			writes := []Evidence{}
			for _, w := range p.Writes {
				writes = append(writes, w.Evidence)
			}
			out = append(out, SDKErrorEffectWitness211{WriteConservationID222: p.ID, Actor: "HOST_PARTIAL_WRITE_CONSERVATION_REVIEWER", Policy: WriteConservationPolicy222, SourceDigest: s.Digest, Field: v.field, Target: p.Amount, Start: loc[0], End: loc[1], Quote: v.text[loc[0]:loc[1]], WriteEvidence: writes, Check: "TRANSFER_ZERO_CONSERVATION_COUNTEREXAMPLE", Scope: partialWriteScope222})
		}
	}
	return out
}
