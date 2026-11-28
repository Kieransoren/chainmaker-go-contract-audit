package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const zeroConservationCheck222 = "TRANSFER_ZERO_CONSERVATION_COUNTEREXAMPLE"

func partialTransferFixture222(t *testing.T, reverse bool) (Snapshot, Finding) {
	t.Helper()
	src := transferTestSource(true, reverse)
	src = strings.Replace(src, transferSenderWrite, `_=sdk.Instance.PutStateFromKey(senderKey,strconv.Itoa(senderBalance));`, 1)
	s := currentSnapshot207(t, transferFixture(t, src))
	f := flowFinding211(t, s, "main.go", `_=sdk.Instance.PutStateFromKey(senderKey,strconv.Itoa(senderBalance))`, "CM-G04")
	f.Reason = "发送方写入错误被丢弃。"
	f.Preconditions = "读取与解析成功；SDK调用正常返回。"
	f.Suggestion = "检查发送方和接收方PutStateFromKey的返回错误，失败立即返回sdk.Error，保留全部读取和数值检查。"
	return s, f
}
func TestV222RecordedZeroConservationQualifications(t *testing.T) {
	raw, e := os.ReadFile(filepath.Join("testdata", "v222", "sdk_error_effect.json"))
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct {
		Arm    string `json:"arm"`
		Digest string `json:"source_digest"`
		Files  map[string]struct {
			SHA   string `json:"sha256"`
			Bytes []byte `json:"bytes"`
		} `json:"source_files"`
		Finding Finding `json:"finding"`
		Basis   string  `json:"basis"`
	}
	if json.Unmarshal(raw, &cases) != nil || len(cases) != 2 {
		t.Fatal("fixture")
	}
	for _, tc := range cases {
		t.Run(tc.Arm, func(t *testing.T) {
			dir := t.TempDir()
			for n, f := range tc.Files {
				if Hash(f.Bytes) != f.SHA {
					t.Fatal("source pin")
				}
				if e := AtomicWrite(filepath.Join(dir, n), f.Bytes); e != nil {
					t.Fatal(e)
				}
			}
			u := &unifiedSession{q: Request{Path: dir}, r: Report{Quality: &QualityReport{}}}
			if e := snapshotStage(context.Background(), u); e != nil {
				t.Fatal(e)
			}
			s := u.source
			if s.Digest != tc.Digest || ValidateEvidence(s, tc.Finding.Evidence) != nil {
				t.Fatal("binding")
			}
			failures := reviewBoundFieldFailures(s, tc.Finding, tc.Basis)
			for _, field := range []string{"reason", "basis"} {
				want := field == "reason" || tc.Arm == "candidate"
				found := false
				for _, f := range failures {
					found = found || f.Field == field && f.Check == zeroConservationCheck222
				}
				if found != want {
					t.Fatalf("%s found%t want%t failures=%s", field, found, want, JSON(failures))
				}
			}
		})
	}
}

func TestV222ZeroConservationProseAndConditionControls(t *testing.T) {
	s, f := partialTransferFixture222(t, false)
	for _, tc := range []struct {
		name, text, pre string
		blocked         bool
	}{
		{"unqualified", "发送方错误被丢弃；发送方未应用且接收方已应用时，破坏守恒。", "amount>=0", true},
		{"explicit_zero", "amount=0时仍破坏守恒。", "amount>=0", true},
		{"positive_precondition", "部分写入破坏守恒。", "amount>0", false},
		{"nonzero_precondition", "部分写入破坏守恒。", "amount!=0", false},
		{"denied_positive_precondition", "部分写入破坏守恒。", "不要求amount>0；amount>=0", true},
		{"local_positive", "仅在amount>0且发送方未应用、接收方已应用时，破坏守恒。", "amount>=0", false},
		{"later_unqualified", "仅在amount>0时破坏守恒；但amount=0时也破坏守恒。", "amount>=0", true},
		{"uncertain", "部分写入可能破坏守恒。", "amount>=0", false},
		{"negative", "部分写入不破坏守恒。", "amount>=0", false},
		{"double_negative", "部分写入并非不破坏守恒。", "amount>=0", true},
		{"quoted_criticism", "原reason中“部分写入破坏守恒”的表述不准确；零金额不改变数值总额。", "amount>=0", false},
		{"denied_criticism", "不能说原reason中“部分写入破坏守恒”的表述不准确。", "amount>=0", true},
		{"error_propagation_only", "仍违反错误传播要求；零金额下总额不变。", "amount>=0", false},
		{"normative", "修复必须保证总额不变，不应破坏守恒。", "amount>=0", false},
		{"zero_contradicts_positive", "即使amount=0也破坏守恒。", "amount>0", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := f
			g.Preconditions = tc.pre
			for _, field := range []string{"reason", "suggestion", "basis"} {
				basis := ""
				g.Reason = "错误被丢弃。"
				g.Suggestion = f.Suggestion
				switch field {
				case "reason":
					g.Reason = tc.text
				case "suggestion":
					g.Suggestion = tc.text
				case "basis":
					basis = tc.text
				}
				found := false
				for _, failure := range reviewBoundFieldFailures(s, g, basis) {
					found = found || failure.Field == field && failure.Check == zeroConservationCheck222
				}
				if found != tc.blocked {
					t.Fatalf("field%s blocked%t want%t text%s", field, found, tc.blocked, tc.text)
				}
			}
		})
	}
}

func TestV222PartialWriteConservationMatrix(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		name := "sender_first"
		if reverse {
			name = "receiver_first"
		}
		t.Run(name, func(t *testing.T) {
			s, f := partialTransferFixture222(t, reverse)
			plan := buildRepairFieldPlan(s, CandidateRecord{Draft: f})
			var v struct {
				Proof *struct {
					SourceDigest string   `json:"source_digest"`
					Owner        Evidence `json:"function"`
					Amount       string   `json:"amount_symbol"`
					Cases        []struct {
						Bits            int    `json:"int_bits"`
						Amount          string `json:"amount"`
						SenderApplied   bool   `json:"sender_applied"`
						ReceiverApplied bool   `json:"receiver_applied"`
						Before          string `json:"unique_key_total_before"`
						After           string `json:"unique_key_total_after"`
						Observed        bool   `json:"observed"`
					} `json:"cases"`
				} `json:"host_write_conservation222"`
			}
			if json.Unmarshal(JSON(plan), &v) != nil || v.Proof == nil || v.Proof.SourceDigest != s.Digest || v.Proof.Amount != "amount" || ValidateEvidence(s, v.Proof.Owner) != nil {
				t.Fatalf("source proof unavailable %s", JSON(plan))
			}
			zero, positive := 0, 0
			for _, c := range v.Proof.Cases {
				if c.Observed || c.Before != "60" {
					t.Fatal("not a scoped countermodel", c)
				}
				if c.Amount == "0" {
					zero++
					if c.After != "60" {
						t.Fatal("zero conservation", c)
					}
				} else if c.Amount == "7" {
					positive++
					want := "60"
					if c.SenderApplied && !c.ReceiverApplied {
						want = "53"
					}
					if !c.SenderApplied && c.ReceiverApplied {
						want = "67"
					}
					if c.After != want {
						t.Fatal("partial effect", c)
					}
				}
			}
			if zero != 8 || positive != 8 {
				t.Fatal("matrix coverage", zero, positive)
			}
		})
	}
}

func TestV222PartialTransferUnsupportedSourceAndLegacy(t *testing.T) {
	for _, kind := range []string{"strict_positive", "changed_update", "extra_effect", "fake_sdk_alias", "legacy"} {
		t.Run(kind, func(t *testing.T) {
			s, f := partialTransferFixture222(t, false)
			if kind == "legacy" {
				s.sdkPaths222 = false
			} else {
				src := ""
				for _, v := range s.Manifest.Files {
					if v.Path == "main.go" {
						src = string(v.Data)
					}
				}
				switch kind {
				case "strict_positive":
					src = strings.Replace(src, "if amount<0", "if amount<=0", 1)
				case "changed_update":
					src = strings.Replace(src, "receiverBalance+=amount", "receiverBalance+=amount;receiverBalance++", 1)
				case "extra_effect":
					src = strings.Replace(src, "return sdk.Success", `_=sdk.Instance.PutStateFromKey("fee","1");return sdk.Success`, 1)
				case "fake_sdk_alias":
					src = strings.Replace(src, "_=sdk.Instance.PutStateFromKey", "_=other.Instance.PutStateFromKey", 1)
				}
				s = currentSnapshot207(t, transferFixture(t, src))
				quote := `_=sdk.Instance.PutStateFromKey(senderKey,strconv.Itoa(senderBalance))`
				if kind == "fake_sdk_alias" {
					quote = strings.Replace(quote, "sdk.Instance", "other.Instance", 1)
				}
				f = flowFinding211(t, s, "main.go", quote, "CM-G04")
			}
			f.Reason = "部分写入破坏守恒。"
			f.Preconditions = "amount>=0"
			if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), zeroConservationCheck222) {
				t.Fatal("unsupported/zero-rejected source got a zero counterexample")
			}
			if kind == "legacy" && strings.Contains(string(JSON(buildRepairFieldPlan(s, CandidateRecord{Draft: f}))), "host_write_conservation222") {
				t.Fatal("legacy body changed")
			}
		})
	}
}

func TestV222ZeroConservationFormalCorrectionAndSave(t *testing.T) {
	for _, tc := range []struct {
		name       string
		fix, known bool
	}{{"unfixed", false, true}, {"corrected", true, true}, {"unknown_usage", true, false}} {
		fix := tc.fix
		name := tc.name
		t.Run(name, func(t *testing.T) {
			s, _ := partialTransferFixture222(t, false)
			dir := t.TempDir()
			for _, v := range s.Manifest.Files {
				if e := AtomicWrite(filepath.Join(dir, v.Path), v.Data); e != nil {
					t.Fatal(e)
				}
			}
			bad := "发送方写入错误被丢弃；在发送方未应用而接收方已应用的假设下，部分写入破坏守恒。"
			good := "发送方写入错误被丢弃；仅在amount>0且发送方未应用、接收方已应用的假设下，部分写入破坏守恒；amount=0不改变数值总额，错误传播问题仍在。"
			pre := "两次读取与数值解析成功，amount>=0；假设发送方写入未应用、接收方写入已应用，不据此推断提交或回滚。"
			advice := "检查发送方和接收方PutStateFromKey的返回错误，失败立即返回sdk.Error；保留全部读取、数值和身份检查。"
			calls := 0
			seen := false
			initialSeen := false
			caller := func(_ context.Context, _ ModelConfig, prompt string, input, output interface{}) (Usage, error) {
				calls++
				if prompt == discoveryContract {
					output.(*ModelOutput).Findings = []ModelFinding{}
					return Usage{Requests: 1, CostKnownUSD: tc.known}, nil
				}
				seen = seen || strings.Contains(string(JSON(input)), "host_write_conservation222")
				if !strings.Contains(prompt, reviewRepairContract) {
					initialSeen = strings.Contains(string(JSON(input)), "host_write_conservation222")
				}
				for _, c := range input.(map[string]interface{})["candidates"].([]map[string]interface{}) {
					reason := bad
					if fix && strings.Contains(prompt, reviewRepairContract) {
						reason = good
					}
					output.(*ReviewOutput).Decisions = append(output.(*ReviewOutput).Decisions, ReviewDecision{ID: c["candidate_id"].(string), Disposition: "revise", Basis: reason, Patch: &ReviewPatch{Reason: &reason, Preconditions: &pre, Suggestion: &advice}})
				}
				return Usage{Requests: 1, CostKnownUSD: tc.known}, nil
			}
			store := Store{Root: t.TempDir()}
			r, e := runUnified(context.Background(), store, Request{Path: dir, Project: "conservation222", Mode: "audit", Model: qualityTestConfig()}, caller)
			want := "PARTIAL"
			if fix && tc.known {
				want = "COMPLETE"
			}
			wantCalls := 2
			repairOK := r.Quality.ReviewRepair == nil
			if tc.known {
				wantCalls = 3
				repairOK = r.Quality.ReviewRepair != nil && r.Quality.ReviewRepair.CallsAdded == 1
			}
			if e != nil || calls != wantCalls || !seen || !initialSeen || r.Quality.Execution != want || !repairOK || r.Gate != "REVIEW_REQUIRED" || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" {
				t.Fatalf("e%v calls%d proof%t %s", e, calls, seen, JSON(r))
			}
			loaded, raw, e := store.Load(r.ID)
			if e != nil || loaded.Quality.Execution != want || !strings.Contains(string(raw), "host_write_conservation222") {
				t.Fatal("saved context/report", e)
			}
			if fix && tc.known && (len(r.Findings) != 1 || r.Findings[0].Reason != good) {
				t.Fatal("fixed explanation lost")
			}
		})
	}
}
