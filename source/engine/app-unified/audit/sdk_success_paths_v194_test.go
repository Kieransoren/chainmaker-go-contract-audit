package audit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const overwriteSDKPath194 = `func record(raw string)protogo.Response{err:=cm.Instance.PutState("n","k",raw);stored,err:=cm.Instance.GetState("n","k");if err!=nil{return cm.Error(err.Error())};return cm.Success([]byte(stored))}`
const droppedReadSDKPath194 = `func readTag(id string)(string,error){v,_:=cm.Instance.GetState("tags",id);return v,nil}
func settle(id,value string)protogo.Response{used,e:=readTag(id);if e!=nil{return cm.Error(e.Error())};if used!=""{return cm.Error("duplicate")};if e:=cm.Instance.PutState("tags",id,"1");e!=nil{return cm.Error(e.Error())};if e:=cm.Instance.PutState("values","last",value);e!=nil{return cm.Error(e.Error())};return cm.Success([]byte(value))}`

func pathNamed194(t *testing.T, s Snapshot, name string) SDKSuccessPath194 {
	t.Helper()
	a := SourceSDKSuccessPaths194(s)
	for _, p := range a.Paths {
		if p.Function == name {
			return p
		}
	}
	t.Fatalf("missing %s: %s", name, JSON(a))
	return SDKSuccessPath194{}
}
func checkPathEvidence194(t *testing.T, s Snapshot, p SDKSuccessPath194) {
	t.Helper()
	check := func(e Evidence) {
		t.Helper()
		if err := ValidateEvidence(s, e); err != nil {
			t.Fatalf("unbound evidence: %+v: %v", e, err)
		}
	}
	check(p.Evidence)
	check(p.Success)
	for _, op := range p.Operations {
		check(op.CallerCall)
		check(op.SDKCall)
	}
	for _, g := range p.Guards {
		check(g.Evidence)
	}
	if p.SourceDigest != s.Digest || p.ID == "" || p.Version != SDKSuccessPathVersion194 {
		t.Fatal("unbound identity", p)
	}
}

func TestV194OverwrittenWriteErrorNeedsLaterReadSuccess(t *testing.T) {
	s := decisionFixture(t, overwriteSDKPath194, false, "")
	p := pathNamed194(t, s, "record")
	checkPathEvidence194(t, s, p)
	if !reflect.DeepEqual(p.RequiredNilErrors, []string{"sdk_2"}) || !reflect.DeepEqual(p.UnconstrainedErrors, []string{"sdk_1"}) {
		t.Fatal(p)
	}
	// Independent outcome specification: after a failed write, read failure must
	// reject; a successful read may reach Success irrespective of write error.
	for mask := 0; mask < 4; mask++ {
		got := true
		for _, id := range p.RequiredNilErrors {
			var n int
			fmt.Sscanf(id, "sdk_%d", &n)
			got = got && mask&(1<<(n-1)) == 0
		}
		want := mask&2 == 0
		if got != want {
			t.Fatalf("mask%d got%v want%v", mask, got, want)
		}
	}
}
func TestV194DroppedReadRequiresBothLaterWritesAndEmptyValueGuard(t *testing.T) {
	s := decisionFixture(t, droppedReadSDKPath194, false, "")
	p := pathNamed194(t, s, "settle")
	checkPathEvidence194(t, s, p)
	if len(p.Operations) != 3 || p.Operations[0].HelperErrorMode != "DISCARDS_SDK_ERROR_RETURNS_NIL" || !reflect.DeepEqual(p.RequiredNilErrors, []string{"sdk_2", "sdk_3"}) || !reflect.DeepEqual(p.UnconstrainedErrors, []string{"sdk_1"}) {
		t.Fatal(p)
	}
	if len(p.Guards) != 4 || p.Guards[0].Kind != "HELPER_RETURNS_NIL_GUARD_ALWAYS_FALSE" || p.Guards[1].Required != `!(used!="")` {
		t.Fatal(p.Guards)
	}
	// Regardless of read error, successful completion needs BOTH writes. A
	// nonempty read value independently rejects; it is never assumed a bypass.
	for empty := 0; empty < 2; empty++ {
		for mask := 0; mask < 8; mask++ {
			got := empty == 1
			for _, id := range p.RequiredNilErrors {
				var n int
				fmt.Sscanf(id, "sdk_%d", &n)
				got = got && mask&(1<<(n-1)) == 0
			}
			want := empty == 1 && mask&6 == 0
			if got != want {
				t.Fatalf("empty%d mask%d", empty, mask)
			}
		}
	}
}
func TestV194ForwardedReadErrorIsRejectedByCaller(t *testing.T) {
	body := strings.Replace(droppedReadSDKPath194, `v,_:=cm.Instance.GetState("tags",id);return v,nil`, `return cm.Instance.GetState("tags",id)`, 1)
	s := decisionFixture(t, body, false, "")
	p := pathNamed194(t, s, "settle")
	if !reflect.DeepEqual(p.RequiredNilErrors, []string{"sdk_1", "sdk_2", "sdk_3"}) || len(p.UnconstrainedErrors) != 0 || p.Operations[0].HelperErrorMode != "FORWARDS_SDK_ERROR" {
		t.Fatal(p)
	}
	checkPathEvidence194(t, s, p)
}
func TestV194ReceiverHelperBindsActualTypeAndErrorOwner(t *testing.T) {
	body := `type Contract struct{}
func(c *Contract)write(value string)error{return cm.Instance.PutState("n","k",value)}
func(c *Contract)record(raw string)protogo.Response{if e:=c.write(raw);e!=nil{return cm.Error(e.Error())};return cm.Success([]byte(raw))}`
	s := decisionFixture(t, body, false, "")
	p := pathNamed194(t, s, "Contract.record")
	if len(p.Operations) != 1 || p.Operations[0].Helper != "write" || p.Operations[0].HelperErrorMode != "FORWARDS_SDK_ERROR" || len(p.RequiredNilErrors) != 1 || !strings.Contains(p.Guards[0].Evidence.Quote, "cm.Error") {
		t.Fatal(p)
	}
	checkPathEvidence194(t, s, p)
	body = strings.Replace(body, "if e:=c.write(raw);e!=nil{return cm.Error(e.Error())}", "c.write(raw)", 1)
	p = pathNamed194(t, decisionFixture(t, body, false, ""), "Contract.record")
	if len(p.RequiredNilErrors) != 0 || len(p.UnconstrainedErrors) != 1 || p.Operations[0].ErrorBound {
		t.Fatal("ignored forwarded error approved", p)
	}
}
func TestV194RejectsAmbiguousOrSideEffectingSource(t *testing.T) {
	base := `func record(raw string)protogo.Response{if e:=save(raw);e!=nil{return cm.Error(e.Error())};return cm.Success([]byte(raw))}`
	for name, body := range map[string]string{
		"defer":                 strings.Replace(base, "{if e:=", "{defer save(raw);if e:=", 1),
		"else":                  strings.Replace(base, `return cm.Error(e.Error())}`, `return cm.Error(e.Error())}else{raw="x"}`, 1),
		"loop":                  strings.Replace(base, "{if e:=", "{for false{};if e:=", 1),
		"side_effect_argument":  strings.Replace(base, "save(raw)", "save(next(raw))", 1),
		"duplicate_helper":      base + "\n" + `func save(x string)error{return cm.Instance.PutState("x","x",x)}`,
		"local_shadow":          strings.Replace(base, "{if e:=", "{save:=func(v string)error{return nil};if e:=", 1),
		"reversed_error_guard":  strings.Replace(base, "e!=nil", "e==nil", 1),
		"callback_result":       strings.Replace(base, "[]byte(raw)", "[]byte(next(raw))", 1),
		"unsupported_sdk":       strings.Replace(base, "save(raw)", `cm.Instance.DelState("n",raw)`, 1),
		"function_duplicate":    base + "\n" + base,
		"nonliteral_read_guard": strings.Replace(base, ";return cm.Success", `;if raw=="x"{return cm.Error("x")};return cm.Success`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			a := SourceSDKSuccessPaths194(decisionFixture(t, body, false, ""))
			if len(a.Paths) != 0 || len(a.Unsupported) == 0 {
				t.Fatal(a)
			}
		})
	}
}
func TestV194CrossFileBuiltinAndSDKShadowReject(t *testing.T) {
	base := decisionFixture(t, overwriteSDKPath194, false, "")
	for _, name := range []string{"nil", "error", "byte", "string", "cm"} {
		t.Run(name, func(t *testing.T) {
			s := base
			s.Manifest.Files = append(append([]File{}, base.Manifest.Files...), File{Path: "shadow.go", Data: []byte("package p\nvar " + name + " int\n")})
			a := SourceSDKSuccessPaths194(s)
			if len(a.Paths) != 0 {
				t.Fatal("cross-file package shadow accepted", a)
			}
		})
	}
}
func TestV194EvidenceIdentityChangesAndSDKMismatchStaysUnknown(t *testing.T) {
	s := decisionFixture(t, overwriteSDKPath194, false, "")
	a := pathNamed194(t, s, "record")
	s2 := decisionFixture(t, strings.Replace(overwriteSDKPath194, `"n"`, `"renamed"`, 1), false, "")
	b := pathNamed194(t, s2, "record")
	if a.ID == b.ID || a.SourceDigest == b.SourceDigest {
		t.Fatal("source identities reused")
	}
	if got := SourceSDKSuccessPaths194(decisionFixture(t, overwriteSDKPath194, false, "v2.3.3")); got.Status != "UNSUPPORTED_SDK" || len(got.Paths) != 0 {
		t.Fatal(got)
	}
}
func TestV194UnifiedSnapshotAndModelContextShareBoundFactsWithLegacyOmission(t *testing.T) {
	fixture := decisionFixture(t, overwriteSDKPath194, false, "")
	dir := t.TempDir()
	for _, f := range fixture.Manifest.Files {
		p := filepath.Join(dir, f.Path)
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(p, f.Data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	for _, legacy := range []bool{false, true} {
		s := &unifiedSession{q: Request{Path: dir, LegacySDKSuccessPathsForEvaluation: legacy}, r: Report{Quality: &QualityReport{}}}
		if e := snapshotStage(context.Background(), s); e != nil {
			t.Fatal(e)
		}
		input := sourceInput(s)
		_, present := input["sdk_success_paths"]
		if legacy {
			if present || s.r.Quality.SDKSuccessPaths != nil || strings.Contains(string(JSON(s.r.Quality)), `"source_sdk_success_paths"`) {
				t.Fatal("legacy context changed")
			}
			continue
		}
		if !present || s.r.Quality.SDKSuccessPaths != s.source.sdkSuccessPaths194 || s.r.Quality.SourceExecuted {
			t.Fatal("facts absent or misattributed")
		}
		p := pathNamed194(t, s.source, "record")
		view := input["sdk_success_paths"].(map[string]interface{})
		rows := view["paths"].([]map[string]interface{})
		if len(rows) != 1 || rows[0]["path_id"] != p.ID || strings.Contains(string(JSON(view)), p.Evidence.Quote) {
			t.Fatal("compact path lost ID or repeated function source", view)
		}
		if input["sdk_success_path_obligations"] != sdkSuccessPathObligations194 {
			t.Fatal("missing conditional scope")
		}
	}
}
func TestV194ActualRecordedSourcePaths(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("explicit project root required for frozen development sources")
	}
	for _, tc := range []struct {
		dir, name string
		nilIDs    []string
	}{
		{"comparison-data/contracts/3bc976b80955", "record", []string{"sdk_2"}},
		{"datasets-transfer-v15/contracts/fccb293a5d78", "Contract.Settle", []string{"sdk_2", "sdk_3"}},
		{"datasets-acceptance-v18/contracts/855a44fc38a3", "Contract.commit", []string{"sdk_1", "sdk_2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, e := SnapshotDir(filepath.Join(root, tc.dir))
			if e != nil {
				t.Fatal(e)
			}
			p := pathNamed194(t, s, tc.name)
			if !reflect.DeepEqual(p.RequiredNilErrors, tc.nilIDs) {
				t.Fatal(p)
			}
			checkPathEvidence194(t, s, p)
		})
	}
}
