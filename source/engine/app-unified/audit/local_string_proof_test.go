package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func localStringFixture(t *testing.T, body string) (Snapshot, Finding) {
	t.Helper()
	s, f := adviceReferenceFinding(t)
	dir := t.TempDir()
	for _, file := range s.Manifest.Files {
		p := filepath.Join(dir, filepath.FromSlash(file.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		data := file.Data
		if file.Path == "decorate.go" {
			data = []byte(body)
		}
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ss := &unifiedSession{q: Request{Path: dir}, r: Report{Quality: &QualityReport{}}}
	if err := snapshotStage(context.Background(), ss); err != nil {
		t.Fatal(err)
	}
	index := indexFlows211(ss.source)
	if index == nil {
		return ss.source, f
	}
	for _, fn := range index.ordered {
		if fn.decl.Name.Name == "decorate" {
			f.Evidence = fn.unit.evidence(fn.decl)
			break
		}
	}
	return ss.source, f
}

// Independent concrete substitution of the generated symbolic record, never
// compilation/execution of an audited contract or its proposed patch.
func localStringValue(t *testing.T, x LocalStringExpr, input string, entry map[string]string) string {
	t.Helper()
	out := ""
	for _, a := range x {
		switch a.Kind {
		case "literal":
			out += a.Value
		case "input":
			out += input
		case "entry_global":
			v, ok := entry[a.Value]
			if !ok {
				t.Fatalf("unbound global %s", a.Value)
			}
			out += v
		default:
			t.Fatal("unknown atom")
		}
	}
	return out
}

func TestLocalStringProofReadBeforeWriteAndPaths(t *testing.T) {
	s, f := adviceReferenceFinding(t)
	p := sourceLocalStringProof(s, f)
	if p == nil || len(p.Paths) != 2 {
		t.Fatal("missing two symbolic branches")
	}
	for _, tc := range []struct{ old, input, want string }{{"", "", ""}, {"", "B", "B"}, {"A", "", "A:"}, {"A", "B", "A:B"}, {"旧值", "新值", "旧值:新值"}, {" ", "x", " :x"}} {
		t.Run(tc.old+"/"+tc.input, func(t *testing.T) {
			matches := 0
			for _, path := range p.Paths {
				entry := map[string]string{"shard.last": tc.old}
				match := true
				for _, c := range path.Conditions {
					a, b := localStringValue(t, c.Left, tc.input, entry), localStringValue(t, c.Right, tc.input, entry)
					if c.Operator == "==" {
						match = match && a == b
					} else if c.Operator == "!=" {
						match = match && a != b
					} else {
						t.Fatal("unknown predicate")
					}
				}
				if !match {
					continue
				}
				matches++
				if localStringValue(t, path.Returned, tc.input, entry) != tc.want {
					t.Fatalf("wrong symbolic return %s", JSON(path))
				}
				if len(path.Operations) != 4 || path.Operations[0].Kind != "local_assignment" || path.Operations[1].Kind != "global_assignment" || path.Operations[2].Kind != "branch_guard" || localStringValue(t, path.Operations[1].Value, tc.input, entry) != tc.input {
					t.Fatal("assignment ordering")
				}
				if path.Operations[0].Evidence.Start >= path.Operations[1].Evidence.Start {
					t.Fatal("read moved after update")
				}
				if path.Operations[1].Evidence.Start >= path.Operations[2].Evidence.Start || path.Operations[2].Condition == nil {
					t.Fatal("branch condition lost its source order")
				}
			}
			if matches != 1 {
				t.Fatal("expected exactly one branch", matches)
			}
		})
	}
	text := localStringProofText(p)
	if !strings.Contains(text, "进入函数时的(shard.last)") || !strings.Contains(text, "不证明") || !strings.Contains(text, "SDK写入载荷") {
		t.Fatal("missing symbolic distinction/scope")
	}
	for _, path := range p.Paths {
		for _, op := range path.Operations {
			if ValidateEvidence(s, op.Evidence) != nil {
				t.Fatal("bad operation source")
			}
		}
	}
}

func TestLocalStringProofVariantsAndUnsupported(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		supported  bool
		want       string
	}{
		{"renamed", `package contract;type box struct{prior string};var cache box;func decorate(x string)string{before:=cache.prior;cache.prior=x;if before!=""{return x+"|"+before}else{return x}}`, true, "X|O"},
		{"read-after-update", `package contract;type box struct{last string};var shard box;func decorate(body string)string{shard.last=body;old:=shard.last;if old==""{return body};return old+":"+body}`, true, "X:X"},
		{"pure-control", `package contract;func decorate(body string)string{return body}`, true, "X"},
		{"global-string", `package contract;var last string;func decorate(body string)string{old:=last;last=body;return old+body}`, true, "OX"},
		{"local-reassignment", `package contract;func decorate(body string)string{x:=body;x=x+"!";return x}`, true, "X!"},
		{"call", `package contract;func decorate(body string)string{return helper(body)};func helper(x string)string{return x}`, false, ""},
		{"loop", `package contract;func decorate(body string)string{for i:=0;i<2;i++{};return body}`, false, ""},
		{"pointer", `package contract;type box struct{last string};var shard *box;func decorate(body string)string{return shard.last+body}`, false, ""},
		{"numeric-field", `package contract;type box struct{last int};var shard box;func decorate(body string)string{return shard.last+body}`, false, ""},
		{"cast", `package contract;func decorate(body string)string{return string(body)}`, false, ""},
		{"defer", `package contract;func decorate(body string)string{defer func(){}();return body}`, false, ""},
		{"method", `package contract;type box struct{};func (b box)decorate(body string)string{return body}`, false, ""},
		{"shadow", `package contract;type box struct{last string};var shard box;func decorate(body string)string{shard:=box{};return shard.last+body}`, false, ""},
		{"if-init", `package contract;func decorate(body string)string{if x:=body;x==""{return x};return body}`, false, ""},
		{"incomplete-return", `package contract;func decorate(body string)string{if body==""{return body}}`, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := localStringFixture(t, tc.code)
			p := sourceLocalStringProof(s, f)
			if (p != nil) != tc.supported {
				t.Fatalf("supported=%v", p != nil)
			}
			if p == nil {
				return
			}
			matches := 0
			for _, path := range p.Paths {
				entry := map[string]string{"cache.prior": "O", "shard.last": "O", "last": "O"}
				match := true
				for _, c := range path.Conditions {
					equal := localStringValue(t, c.Left, "X", entry) == localStringValue(t, c.Right, "X", entry)
					match = match && (c.Operator == "==" && equal || c.Operator == "!=" && !equal)
				}
				if match {
					matches++
					if localStringValue(t, path.Returned, "X", entry) != tc.want {
						t.Fatal("unexpected result", string(JSON(path)))
					}
				}
			}
			if matches != 1 {
				t.Fatal("branch ambiguity")
			}
		})
	}
}

func TestLocalStringProofFieldSelectionBindings(t *testing.T) {
	s, f := adviceReferenceFinding(t)
	f.Reason = "实际交易已经成功提交账本。"
	catalog := sourceFieldRegistry242(s, f)
	var reason, basis string
	for _, v := range catalog {
		if v.Kind == "local_string_symbolic_paths" {
			if v.Field == "reason" {
				reason = v.ID
			}
			if v.Field == "basis" {
				basis = v.ID
			}
		}
	}
	if reason == "" || basis == "" {
		t.Fatal("missing offered local fields")
	}
	d := ReviewDecision{Disposition: "revise", SourceBasis242: basis, Patch: &ReviewPatch{SourceFields242: []SourceFieldRef242{{Field: "reason", ID: reason}}}}
	m, checks := materializeSourceFields242(s, f, &d)
	if len(checks) > 0 || m == nil {
		t.Fatal(checks)
	}
	got := patchFinding(f, d.Patch)
	if got.Reason == f.Reason || m.Incoming["reason"] != f.Reason || !strings.Contains(got.Reason, "不证明") {
		t.Fatal("raw/canonical attribution lost")
	}
	text := "实际已经提交"
	bad := d
	bad.Patch = &ReviewPatch{Reason: &text, SourceFields242: []SourceFieldRef242{{Field: "reason", ID: reason}}}
	if _, checks = materializeSourceFields242(s, f, &bad); len(checks) == 0 {
		t.Fatal("raw override accepted")
	}
	f2 := f
	f2.Evidence.Quote = "fake"
	if _, checks = materializeSourceFields242(s, f2, &d); len(checks) == 0 {
		t.Fatal("cross evidence selected")
	}
	s2 := s
	s2.Digest = strings.Repeat("0", 64)
	if sourceLocalStringProof(s2, f) != nil {
		t.Fatal("stale digest proved")
	}
}

func TestLocalStringProofUnifiedSelection(t *testing.T) {
	_, f := adviceReferenceFinding(t)
	f.Suggestion = adviceGoodReference
	f.Reason = "实际账本已经发生不同提交。"
	calls := 0
	caller := func(_ context.Context, _ ModelConfig, p string, input, output interface{}) (Usage, error) {
		calls++
		if p == discoveryContract {
			output.(*ModelOutput).Findings = []ModelFinding{{Category: f.Category, Evidence: f.Evidence, Reason: f.Reason, Preconditions: f.Preconditions, Suggestion: f.Suggestion}}
		} else {
			if !strings.Contains(string(JSON(input)), "host_local_string_paths") {
				t.Fatal("missing symbolic input")
			}
			for _, v := range input.(map[string]interface{})["candidates"].([]map[string]interface{}) {
				d := ReviewDecision{ID: v["candidate_id"].(string), Disposition: "revise", Patch: &ReviewPatch{}}
				for _, offer := range v["source_field_catalog242"].([]map[string]interface{}) {
					if offer["kind"] == "local_string_symbolic_paths" {
						field, id := offer["field"].(string), offer["template_id"].(string)
						if field == "basis" {
							d.SourceBasis242 = id
						} else {
							d.Patch.SourceFields242 = append(d.Patch.SourceFields242, SourceFieldRef242{Field: field, ID: id})
						}
					}
				}
				output.(*ReviewOutput).Decisions = append(output.(*ReviewOutput).Decisions, d)
			}
		}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
	}
	store := Store{Root: t.TempDir()}
	r, err := runUnified(context.Background(), store, Request{Path: filepath.Join("testdata", "precondition-effect", "source"), Mode: "audit", Project: "local-string-proof", Model: qualityTestConfig()}, caller)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || r.Findings[0].Reason == f.Reason || r.Quality.Execution != "COMPLETE" {
		t.Fatalf("selection not applied: %s", JSON(r.Quality))
	}
	loaded, _, err := store.Load(r.ID)
	if err != nil || loaded.Quality.SourceExecuted || loaded.Quality.Semantics != "UNREVIEWED" || loaded.Gate != "REVIEW_REQUIRED" {
		t.Fatal("boundary", err)
	}
	if calls != 2 {
		t.Fatal("unexpected model call count", calls)
	}
	if len(loaded.Quality.Candidates) != 1 || loaded.Quality.Candidates[0].LocalStringProof == nil || len(loaded.Quality.Candidates[0].LocalStringProof.Paths) != 2 {
		t.Fatal("typed symbolic evidence missing from stored report")
	}
	var raw map[string]interface{}
	if json.Unmarshal(JSON(loaded.Quality), &raw) != nil || !strings.Contains(string(JSON(raw)), f.Reason) {
		t.Fatal("raw model text discarded")
	}
}

func TestLocalStringProofOfflineEntry(t *testing.T) {
	store := Store{Root: t.TempDir()}
	r, err := Run(context.Background(), store, Request{Path: filepath.Join("testdata", "precondition-effect", "source"), Project: "offline-string-proof", Mode: "audit", Model: ModelConfig{Kind: "off"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Quality == nil || r.Quality.Execution != "RULES_ONLY" || r.Quality.SourceExecuted || len(r.Quality.Calls) != 0 {
		t.Fatal("offline source facts changed execution boundary")
	}
	loaded, _, err := store.Load(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	bound := 0
	for _, c := range loaded.Quality.Candidates {
		if c.LocalStringProof != nil {
			bound++
			if len(c.LocalStringProof.Paths) != 2 {
				t.Fatal("lost paths")
			}
		}
	}
	if bound != 1 {
		t.Fatal("offline entry omitted source proof", bound)
	}
}
