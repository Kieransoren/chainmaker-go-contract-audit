package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV198RecordedFullRunKeepsAll197HTTPBodiesAndModelProse(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("requires original1973-call tapes")
	}
	raw, e := os.ReadFile(filepath.Join(root, "outputs/quality-v1.9.6-stages/public-manifest.json"))
	if e != nil {
		t.Fatal(e)
	}
	var manifest []struct {
		ID   string `json:"case_id"`
		Path string `json:"path"`
	}
	if json.Unmarshal(raw, &manifest) != nil {
		t.Fatal("manifest")
	}
	for _, cid := range []string{"73c99885fb17", "f93f9d8c6568"} {
		t.Run(cid, func(t *testing.T) {
			raw, e := os.ReadFile(filepath.Join(root, "outputs/quality-v1.9.7-recovery", cid, "result.json"))
			if e != nil {
				t.Fatal(e)
			}
			var tape struct {
				Report Report `json:"report"`
			}
			if json.Unmarshal(raw, &tape) != nil || tape.Report.Quality == nil || len(tape.Report.Quality.Calls) != 3 {
				t.Fatal("not original197 complete tape")
			}
			original := tape.Report
			source := ""
			for _, m := range manifest {
				if m.ID == cid {
					source = filepath.Join(root, filepath.FromSlash(m.Path))
				}
			}
			if source == "" {
				t.Fatal("pinned source absent")
			}
			for _, legacy := range []bool{true, false} {
				name := "source-facts-view"
				if legacy {
					name = "original197-control"
				}
				t.Run(name, func(t *testing.T) {
					prior := http.DefaultTransport
					defer func() { http.DefaultTransport = prior }()
					index := 0
					http.DefaultTransport = bindingTransport197(func(request *http.Request) (*http.Response, error) {
						if request.URL.String() != "https://api.deepseek.com/chat/completions" || index >= len(original.Quality.Calls) {
							return nil, fmt.Errorf("NO_NETWORK_OR_EXTRA_REQUEST")
						}
						body, e := io.ReadAll(io.LimitReader(request.Body, 128*1024+1))
						request.Body.Close()
						call := original.Quality.Calls[index]
						if e != nil || Hash(body) != call.RequestSHA || call.Error != "" {
							return nil, fmt.Errorf("ORIGINAL197_HTTP_BODY_CHANGED_%d", index)
						}
						index++
						response := JSON(map[string]interface{}{"choices": []map[string]interface{}{{"finish_reason": "stop", "message": map[string]string{"content": call.RawOutput}}}, "usage": map[string]int{"prompt_tokens": call.Usage.InputTokens, "completion_tokens": call.Usage.OutputTokens}})
						return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(response)), Request: request}, nil
					})
					config, e := DeepSeekConfig("synthetic-native-view-offline-key")
					if e != nil {
						t.Fatal(e)
					}
					// Replay the original197 claim policy; current203 obligations have
					// separate tests against these immutable model fields and tapes.
					// The219 correction contract is separately tested; this fixture
					// requires the original three HTTP bodies byte for byte.
					report, e := Run(context.Background(), Store{Root: t.TempDir()}, Request{Path: source, Project: cid, Version: "recorded198-view", Mode: "audit", Model: config, LegacyNativeReportForEvaluation: legacy, LegacyClaimEvidenceForEvaluation: true, LegacyClaimCompositionForEvaluation: true})
					if e != nil || index != 3 || report.SourceDigest != original.SourceDigest || report.Quality.Execution != "COMPLETE" {
						t.Fatal("full Run changed completion/source or requests", e, index, report.Diagnostics)
					}
					for i, call := range report.Quality.Calls {
						if call.RequestSHA != original.Quality.Calls[i].RequestSHA || call.RawOutput != original.Quality.Calls[i].RawOutput {
							t.Fatal("old raw response/request rewritten")
						}
					}
					if report.Quality.Semantics != "UNREVIEWED" || report.Quality.FixVerification != "NOT_TESTED" || report.Quality.SourceExecuted || report.Gate != "REVIEW_REQUIRED" {
						t.Fatal("facts approved semantics/patch")
					}
					for i, c := range report.Quality.Candidates {
						binding := c.NativeReportBinding
						c.NativeReportBinding = nil
						if string(JSON(c)) != string(JSON(original.Quality.Candidates[i])) {
							t.Fatal("model candidate or reviewer basis rewritten")
						}
						if legacy || cid == "73c99885fb17" {
							if binding != nil {
								t.Fatal("legacy/non-numeric candidate rendered")
							}
							continue
						}
						if binding == nil || binding.ModelText.Basis != c.Basis || binding.ModelText.Reason != original.Findings[0].Reason || binding.ModelText.Preconditions != original.Findings[0].Preconditions || !strings.Contains(binding.FactualBasis, "原模型") {
							t.Fatal("model/host provenance lost", binding)
						}
					}
					if legacy || cid == "73c99885fb17" {
						if string(JSON(report.Findings)) != string(JSON(original.Findings)) {
							t.Fatal("original control/non-numeric findings changed")
						}
						return
					}
					if len(report.Findings) != 1 {
						t.Fatal("risk creation/deletion")
					}
					finding := report.Findings[0]
					before := original.Findings[0]
					if finding.Category != before.Category || finding.ID != before.ID || finding.Evidence != before.Evidence || finding.Suggestion != before.Suggestion || finding.Reason == before.Reason || !strings.Contains(finding.Reason, "wrap_w(A0+1)") || !strings.Contains(finding.Reason, "receiver加法不回绕") {
						t.Fatal("view changed immutable/advice fields or missed exact math")
					}
				})
			}
		})
	}
}
