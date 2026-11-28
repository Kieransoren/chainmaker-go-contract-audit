package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReceiverReplayR01LegacyVerifierMustNotIgnoreNormalization(t *testing.T) {
	dir, s := delegationFixture(t, delegationFixtureSource)
	before := checkReplayRequirements(s)
	if len(before) != 1 || before[0].SourceStatus != "GUARD_AND_MARKER_PRESENT" {
		t.Fatal("control was not established")
	}
	policy := `{"replay_protection":{"recordTicket":{"identifier_parameter":"ticket","marker_namespace":"seen","identifier_normalization":"trim_space"}}}`
	if err := os.WriteFile(filepath.Join(dir, "audit-policy.json"), []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	checks := checkReplayRequirements(s)
	if len(checks) != 1 || checks[0].SourceStatus != "UNSUPPORTED_FLOW" {
		t.Fatal("legacy tool ignored explicit new semantics", string(JSON(checks)))
	}
}

func TestReceiverReplayR01DevelopmentCorpus(t *testing.T) {
	root := os.Getenv("RECEIVER_R01_CORPUS")
	if root == "" {
		t.Skip("frozen development corpus path not configured")
	}
	results := []map[string]interface{}{}
	for _, tc := range []struct{ id, normalization, want string }{
		{"6d86b5b150c1", "", "DECLARED_GUARD_MISSING"}, {"01883934bf77", "", "GUARD_AND_MARKER_PRESENT"},
		{"1f4a02a1916a", "", ""}, {"fb868d69b906", "", ""},
		{"1f4a02a1916a", "trim_space", "GUARD_AND_MARKER_PRESENT"}, {"fb868d69b906", "trim_space", "DECLARED_GUARD_MISSING"},
	} {
		t.Run(tc.id+"/"+tc.normalization, func(t *testing.T) {
			source := filepath.Join(root, tc.id)
			temp := t.TempDir()
			entries, err := os.ReadDir(source)
			if err != nil {
				t.Fatal(err)
			}
			for _, en := range entries {
				if en.IsDir() {
					t.Fatal("unexpected corpus directory")
				}
				data, err := os.ReadFile(filepath.Join(source, en.Name()))
				if err != nil {
					t.Fatal(err)
				}
				if en.Name() == "audit-policy.json" && tc.normalization != "" {
					var p Policy
					if err = json.Unmarshal(data, &p); err != nil {
						t.Fatal(err)
					}
					req := p.Replays["apply"]
					req.Normalization = tc.normalization
					p.Replays["apply"] = req
					data = JSON(p)
				}
				if err = os.WriteFile(filepath.Join(temp, en.Name()), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			s, err := SnapshotDir(temp)
			if err != nil {
				t.Fatal(err)
			}
			p := analyzeReceiverReplayR01(s, "apply")
			if tc.want == "" {
				if p != nil {
					t.Fatal("normalization was inferred without explicit policy")
				}
			} else if p == nil || p.SourceStatus != tc.want || !receiverReplayCanonicalR01(s, p) {
				t.Fatal("corpus mismatch", string(JSON(p)))
			}
			results = append(results, map[string]interface{}{"case_id": tc.id, "explicit_normalization_added": tc.normalization, "source_digest": s.Digest, "proof": p, "evaluation_scope": "development regression;counterfactual policy variants are separate from original frozen comparison;no source execution or model call"})
		})
	}
	if out := os.Getenv("RECEIVER_R01_EVIDENCE"); out != "" {
		if err := os.WriteFile(out, JSON(results), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

const receiverSourceR01 = `package contract
import("strings";sdk "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(*Contract)InitContract()protogo.Response{return sdk.Success(nil)}
func(*Contract)UpgradeContract()protogo.Response{return sdk.Success(nil)}
func(c *Contract)InvokeContract(method string)protogo.Response{switch method{case "apply":return c.apply();default:return sdk.Error("method")}}
func markerValue(value string)string{return strings.TrimSpace(value)}
func(c *Contract)apply()protogo.Response{a:=sdk.Instance.GetArgs();ticket:=string(a["ticket"]);if ticket==""{return sdk.Error("identifier")};old,err:=sdk.Instance.GetState("seen",ticket);if err!=nil{return sdk.Error(err.Error())};if old!=""{return sdk.Error("already")};value:=string(a["value"]);if err:=sdk.Instance.PutState("records",ticket,value);err!=nil{return sdk.Error(err.Error())};if err:=sdk.Instance.PutState("seen",ticket,markerValue(value));err!=nil{return sdk.Error(err.Error())};return sdk.Success([]byte(value))}
`

func receiverSnapshotR01(t testing.TB, src, norm string) Snapshot {
	t.Helper()
	dir := t.TempDir()
	policy := `{"replay_protection":{"apply":{"identifier_parameter":"ticket","marker_namespace":"seen"` + norm + `}}}`
	for name, text := range map[string]string{"main.go": src, "audit-policy.json": policy, "go.mod": "module receiver\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n"} {
		if e := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
	}
	s, e := SnapshotDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func TestReceiverReplayR01RawValueAndConstant(t *testing.T) {
	for _, safe := range []bool{false, true} {
		src := receiverSourceR01
		if safe {
			src = strings.Replace(src, `return strings.TrimSpace(value)`, `return "recorded"`, 1)
		}
		s := receiverSnapshotR01(t, src, "")
		p := analyzeReceiverReplayR01(s, "apply")
		if p == nil || !receiverReplayCanonicalR01(s, p) {
			t.Fatal("unbound", safe)
		}
		if safe {
			if p.SourceStatus != "GUARD_AND_MARKER_PRESENT" || p.Counterexample != nil {
				t.Fatal(string(JSON(p)))
			}
		} else {
			w := p.Counterexample
			if p.SourceStatus != "DECLARED_GUARD_MISSING" || w == nil || w.First["ticket"] == "" || strings.TrimSpace(w.First["value"]) != "" || !w.BothSourceSuccess {
				t.Fatal(string(JSON(p)))
			}
		}
	}
}
func receiverNormalizedSourceR01() string {
	s := strings.Replace(receiverSourceR01, `func markerValue(value string)string{return strings.TrimSpace(value)}`, `func logicalID(ticket string)string{return strings.TrimSpace(ticket)}
func readOnce(key string)(string,error){return sdk.Instance.GetState("seen",key)}`, 1)
	s = strings.Replace(s, `if ticket==""`, `id:=logicalID(ticket);if id==""`, 1)
	s = strings.Replace(s, `old,err:=sdk.Instance.GetState("seen",ticket)`, `marker:=id;old,err:=readOnce(marker)`, 1)
	s = strings.Replace(s, `PutState("records",ticket,value)`, `PutState("records",id,value)`, 1)
	return strings.Replace(s, `PutState("seen",ticket,markerValue(value))`, `PutState("seen",marker,"1")`, 1)
}
func TestReceiverReplayR01NormalizationRequiresPolicy(t *testing.T) {
	for _, wrong := range []bool{false, true} {
		src := receiverNormalizedSourceR01()
		if wrong {
			src = strings.Replace(src, `marker:=id`, `marker:=ticket`, 1)
		}
		if p := analyzeReceiverReplayR01(receiverSnapshotR01(t, src, ""), "apply"); p != nil {
			t.Fatal("inferred business normalization from source", string(JSON(p)))
		}
		p := analyzeReceiverReplayR01(receiverSnapshotR01(t, src, `,"identifier_normalization":"trim_space"`), "apply")
		if p == nil {
			t.Fatal("explicit normalization not bound")
		}
		if wrong {
			w := p.Counterexample
			if p.SourceStatus != "DECLARED_GUARD_MISSING" || w == nil || w.First["ticket"] == w.Second["ticket"] || strings.TrimSpace(w.First["ticket"]) != strings.TrimSpace(w.Second["ticket"]) {
				t.Fatal(string(JSON(p)))
			}
		} else if p.SourceStatus != "GUARD_AND_MARKER_PRESENT" {
			t.Fatal(string(JSON(p)))
		}
	}
}
func TestReceiverReplayR01PayloadDomainGuard(t *testing.T) {
	for _, trim := range []bool{false, true} {
		expr := "value"
		if trim {
			expr = "strings.TrimSpace(value)"
		}
		src := strings.Replace(receiverSourceR01, `value:=string(a["value"]);`, `value:=string(a["value"]);if `+expr+`==""{return sdk.Error("empty")};`, 1)
		p := analyzeReceiverReplayR01(receiverSnapshotR01(t, src, ""), "apply")
		if p == nil {
			t.Fatal("unbound guard")
		}
		want := "DECLARED_GUARD_MISSING"
		if trim {
			want = "GUARD_AND_MARKER_PRESENT"
		}
		if p.SourceStatus != want {
			t.Fatal(string(JSON(p)))
		}
		if !trim && (p.Counterexample == nil || p.Counterexample.First["value"] == "" || strings.TrimSpace(p.Counterexample.First["value"]) != "") {
			t.Fatal("guard-violating witness", string(JSON(p)))
		}
	}
}
func TestReceiverReplayR01PureHelpersAndAliases(t *testing.T) {
	src := strings.Replace(receiverSourceR01, `return strings.TrimSpace(value)`, `return normalize(value)`, 1) + `func normalize(x string)string{return strings.TrimSpace(x)}`
	src = strings.Replace(src, `ticket:=string(a["ticket"]);`, `raw:=string(a["ticket"]);ticket:=raw;`, 1)
	p := analyzeReceiverReplayR01(receiverSnapshotR01(t, src, ""), "apply")
	if p == nil || p.SourceStatus != "DECLARED_GUARD_MISSING" {
		t.Fatal("alias/helper proof missing")
	}
	src = strings.Replace(receiverNormalizedSourceR01(), `return sdk.Instance.GetState("seen",key)`, `return readInner(key)`, 1) + `func readInner(k string)(string,error){return sdk.Instance.GetState("seen",k)}`
	p = analyzeReceiverReplayR01(receiverSnapshotR01(t, src, `,"identifier_normalization":"trim_space"`), "apply")
	if p == nil || p.SourceStatus != "GUARD_AND_MARKER_PRESENT" {
		t.Fatal("read return-chain not bound")
	}
}
func TestReceiverReplayR01UnknownFlowControls(t *testing.T) {
	mutations := map[string]string{
		"missing_read_error": strings.Replace(receiverSourceR01, `if err!=nil{return sdk.Error(err.Error())};`, ``, 1),
		"discarded_write":    strings.Replace(receiverSourceR01, `if err:=sdk.Instance.PutState("records",ticket,value);err!=nil{return sdk.Error(err.Error())};`, `sdk.Instance.PutState("records",ticket,value);`, 1),
		"late_guard":         strings.Replace(receiverSourceR01, `if old!=""{return sdk.Error("already")};`, ``, 1),
		"mutation":           strings.Replace(receiverSourceR01, `if ticket==""`, `ticket="changed";if ticket==""`, 1),
		"map_mutation":       strings.Replace(receiverSourceR01, `ticket:=string`, `a["ticket"]=nil;ticket:=string`, 1),
		"duplicate_getargs":  strings.Replace(receiverSourceR01, `ticket:=string`, `a2:=sdk.Instance.GetArgs();ticket:=string`, 1),
		"receiver_used":      strings.Replace(receiverSourceR01, `a:=sdk.Instance.GetArgs();`, `_ = c;a:=sdk.Instance.GetArgs();`, 1),
		"shadow_receiver":    strings.Replace(receiverSourceR01, `return c.apply();`, `c:=&Contract{};return c.apply();`, 1),
		"extra_route":        strings.Replace(receiverSourceR01, `default:return`, `case "other":return c.apply();default:return`, 1),
		"type_alias":         strings.Replace(receiverSourceR01, `type Contract struct{}`, `type Other struct{};type Contract = Other`, 1),
		"side_effect_helper": strings.Replace(receiverSourceR01, `return strings.TrimSpace(value)`, `sdk.Instance.GetArgs();return strings.TrimSpace(value)`, 1),
		"cyclic_helper":      strings.Replace(receiverSourceR01, `return strings.TrimSpace(value)`, `return markerValue(value)`, 1),
		"global":             receiverSourceR01 + `var counter int`,
		"sdk_replacement":    receiverSourceR01 + `func init(){sdk.Instance=nil}`,
		"unrelated_receiver": strings.Replace(receiverSourceR01, `func(c *Contract)apply`, `type Other struct{};func(c *Other)apply`, 1),
		"early_return":       strings.Replace(receiverSourceR01, `value:=string(a["value"]);`, `return sdk.Success(nil);value:=string(a["value"]);`, 1),
		"defer":              strings.Replace(receiverSourceR01, `a:=sdk.Instance.GetArgs();`, `defer func(){}();a:=sdk.Instance.GetArgs();`, 1),
	}
	for name, src := range mutations {
		t.Run(name, func(t *testing.T) {
			p := analyzeReceiverReplayR01(receiverSnapshotR01(t, src, ""), "apply")
			if p != nil {
				t.Fatal("unproved flow promoted", string(JSON(p)))
			}
		})
	}
}
func TestReceiverReplayR01ProofPins(t *testing.T) {
	for _, mode := range []string{"proof_status", "proof_key", "proof_counterexample", "proof_source", "manifest_bytes", "snapshot_digest", "policy"} {
		t.Run(mode, func(t *testing.T) {
			s := receiverSnapshotR01(t, receiverSourceR01, "")
			p := analyzeReceiverReplayR01(s, "apply")
			if p == nil {
				t.Fatal("no proof")
			}
			switch mode {
			case "proof_status":
				p.SourceStatus = "GUARD_AND_MARKER_PRESENT"
			case "proof_key":
				p.ReadKey.Key = "forged"
			case "proof_counterexample":
				p.Counterexample.First["ticket"] = ""
			case "proof_source":
				p.SourceDigest = "stale"
			case "manifest_bytes":
				s.Manifest.Files[0].Data = append([]byte(" "), s.Manifest.Files[0].Data...)
			case "snapshot_digest":
				s.Digest = "stale"
			case "policy":
				r := s.Policy.Replays["apply"]
				r.Normalization = "trim_space"
				s.Policy.Replays["apply"] = r
			}
			if receiverReplayCanonicalR01(s, p) {
				t.Fatal("tampered proof accepted")
			}
		})
	}
}
func TestReceiverReplayR01PolicyValidationAndCompatibility(t *testing.T) {
	legacy := struct {
		Identifier string `json:"identifier_parameter"`
		Namespace  string `json:"marker_namespace"`
	}{"ticket", "seen"}
	if string(JSON(ReplayRequirement{Identifier: "ticket", Namespace: "seen"})) != string(JSON(legacy)) {
		t.Fatal("legacy wire changed")
	}
	if validateReplayRequirements(Policy{Replays: map[string]ReplayRequirement{"apply": {Identifier: "ticket", Namespace: "seen", Normalization: "lowercase"}}}) == nil {
		t.Fatal("unsupported normalization accepted")
	}
}
