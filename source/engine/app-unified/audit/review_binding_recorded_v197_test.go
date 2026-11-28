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
	"testing"
)

type bindingTransport197 func(*http.Request) (*http.Response, error)

func (f bindingTransport197) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The complete production Run consumes the original two HTTP bodies exactly,
// then one scripted correction. This test has no network fallback/credential.
func TestV197ActualFailedReviewTapesRecoverThroughSameUnifiedRun(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("requires preserved source-bound196 failure tapes")
	}
	manifestRaw, e := os.ReadFile(filepath.Join(root, "outputs/quality-v1.9.6-stages/public-manifest.json"))
	if e != nil {
		t.Fatal(e)
	}
	var manifest []struct {
		ID    string            `json:"case_id"`
		Path  string            `json:"path"`
		Files map[string]string `json:"files"`
	}
	if e = json.Unmarshal(manifestRaw, &manifest); e != nil {
		t.Fatal(e)
	}
	diagnosticRaw, e := os.ReadFile(filepath.Join(root, "outputs/quality-v1.9.7/preimplementation-diagnostic.json"))
	if e != nil {
		t.Fatal(e)
	}
	var diagnostic struct {
		Rows []struct {
			ID    string `json:"case_id"`
			Path  string `json:"original_result_path"`
			SHA   string `json:"original_result_sha256"`
			Error string `json:"error"`
		}
	}
	if e = json.Unmarshal(diagnosticRaw, &diagnostic); e != nil || len(diagnostic.Rows) != 2 {
		t.Fatal(e)
	}
	for _, item := range diagnostic.Rows {
		t.Run(item.ID, func(t *testing.T) {
			raw, e := os.ReadFile(filepath.Join(root, filepath.FromSlash(item.Path)))
			if e != nil || Hash(raw) != item.SHA {
				t.Fatal("original results changed", e)
			}
			var original struct {
				Tasks []struct {
					ID     string `json:"case_id"`
					Report Report `json:"report"`
				}
			}
			if e = json.Unmarshal(raw, &original); e != nil {
				t.Fatal(e)
			}
			var parent *Report
			for i := range original.Tasks {
				if original.Tasks[i].ID == item.ID {
					parent = &original.Tasks[i].Report
				}
			}
			if parent == nil || parent.Quality.Execution != "PARTIAL" || len(parent.Quality.Calls) != 2 {
				t.Fatal("wrong original failure")
			}
			originalBytes := string(JSON(parent))
			sourcePath := ""
			for _, m := range manifest {
				if m.ID == item.ID {
					sourcePath = filepath.Join(root, filepath.FromSlash(m.Path))
					s, e := SnapshotDir(sourcePath)
					if e != nil || s.Digest != parent.SourceDigest {
						t.Fatal("source drift", e)
					}
					for _, f := range s.Manifest.Files {
						if m.Files[f.Path] != f.SHA256 {
							t.Fatal("source pin changed")
						}
					}
				}
			}
			if sourcePath == "" {
				t.Fatal("source not found")
			}
			next := 0
			prefix := 0
			corrections := 0
			actualContentBytes := 0
			prior := http.DefaultTransport
			http.DefaultTransport = bindingTransport197(func(request *http.Request) (*http.Response, error) {
				if request.URL.String() != "https://api.deepseek.com/chat/completions" {
					return nil, fmt.Errorf("TEST_OFFICIAL_ROUTE_ONLY_NO_NETWORK_FALLBACK")
				}
				body, e := io.ReadAll(io.LimitReader(request.Body, 128*1024+1))
				request.Body.Close()
				if e != nil || len(body) > 128*1024 {
					return nil, fmt.Errorf("TEST_BODY_LIMIT")
				}
				var content string
				inputTokens, outputTokens := 100, 20
				if next < len(parent.Quality.Calls) {
					c := parent.Quality.Calls[next]
					if Hash(body) != c.RequestSHA {
						return nil, fmt.Errorf("ORIGINAL_PREFIX_BODY_CHANGED_%d", next)
					}
					if c.Error != "" || c.RawOutput == "" {
						return nil, fmt.Errorf("INVALID_SUCCESSFUL_TRANSPORT_TAPE")
					}
					content = c.RawOutput
					inputTokens = c.Usage.InputTokens
					outputTokens = c.Usage.OutputTokens
					prefix++
				} else {
					if next != 2 {
						return nil, fmt.Errorf("SECOND_CORRECTION_FORBIDDEN")
					}
					var packet struct {
						Messages []struct {
							Content string `json:"content"`
						} `json:"messages"`
					}
					if json.Unmarshal(body, &packet) != nil || len(packet.Messages) != 2 {
						return nil, fmt.Errorf("TEST_MESSAGE_SHAPE")
					}
					actualContentBytes = len(packet.Messages[0].Content) + len(packet.Messages[1].Content)
					var payload struct {
						Recovery   ReviewBindingRecoveryWitness197 `json:"decision_binding_recovery"`
						Candidates []struct {
							ID string `json:"candidate_id"`
						} `json:"candidates"`
					}
					if json.Unmarshal([]byte(packet.Messages[1].Content), &payload) != nil || payload.Recovery.Error != item.Error || payload.Recovery.SourceDigest != parent.SourceDigest || len(payload.Candidates) != 1 || payload.Candidates[0].ID != "candidate-0001" {
						return nil, fmt.Errorf("SOURCE_BOUND_RECOVERY_PACKET_MISSING")
					}
					var correction ReviewOutput
					if json.Unmarshal([]byte(parent.Quality.Calls[1].RawOutput), &correction) != nil || len(correction.Decisions) != 1 {
						return nil, fmt.Errorf("TEST_SCRIPTED_REPLY_INVALID")
					}
					// A NEW scripted reply, not a host mutation of the old response.
					// Numeric prose is deliberately retained: schema recovery does
					// not certify its mathematical quantifiers or any advice.
					correction.Decisions[0].ID = payload.Candidates[0].ID
					if correction.Decisions[0].Patch != nil {
						correction.Decisions[0].Disposition = "revise"
					}
					content = string(JSON(correction))
					corrections++
				}
				next++
				response := JSON(map[string]interface{}{"choices": []map[string]interface{}{{"finish_reason": "stop", "message": map[string]string{"content": content}}}, "usage": map[string]int{"prompt_tokens": inputTokens, "completion_tokens": outputTokens}})
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(response)), Request: request}, nil
			})
			defer func() { http.DefaultTransport = prior }()
			config, e := DeepSeekConfig("synthetic-offline-binding-replay-key")
			if e != nil {
				t.Fatal(e)
			}
			// Preserve the original197 numeric prose while testing its binding
			// recovery. Current203 semantic obligations are tested separately.
			report, e := Run(context.Background(), Store{Root: t.TempDir()}, Request{Path: sourcePath, Project: item.ID, Version: "recorded-binding-recovery-test", Mode: "audit", Model: config, LegacyClaimEvidenceForEvaluation: true})
			if e != nil || prefix != 2 || corrections != 1 || next != 3 || report.Quality.Execution != "COMPLETE" {
				t.Fatal("full Run did not recover exactly once", e, prefix, corrections, report.Quality.Execution, report.Diagnostics, string(JSON(report.Quality.ReviewRepair)))
			}
			trace := report.Quality.ReviewRepair
			if trace == nil || trace.BindingRecovery197 == nil || trace.InitialBindingError != item.Error || trace.CallsAdded != 1 || trace.Status != "PASSED_HOST_CHECKS_REVIEW_REQUIRED" {
				t.Fatal("recovery trace lost", trace)
			}
			if actualContentBytes != trace.BindingRecoveryMessageBytes || actualContentBytes > 48000 {
				t.Fatal("preflight does not measure the exact complete HTTP content")
			}
			if item.ID == "f93f9d8c6568" && trace.BindingRecoveryPrettyBytes <= 48000 {
				t.Fatal("fixture no longer exercises the indented-size false rejection")
			}
			if report.Quality.Semantics != "UNREVIEWED" || report.Quality.FixVerification != "NOT_TESTED" || report.Gate != "REVIEW_REQUIRED" || report.Quality.SourceExecuted {
				t.Fatal("scripted schema repair became semantic/patch approval")
			}
			if string(JSON(parent)) != originalBytes || Hash(raw) != item.SHA {
				t.Fatal("original failure tape/report changed")
			}
			if item.ID == "73c99885fb17" && len(report.Findings) != 0 {
				t.Fatal("valid source-scoped withdrawal not applied")
			}
			if item.ID == "f93f9d8c6568" && (len(report.Findings) != 1 || report.Findings[0].Category != "CM-G05") {
				t.Fatal("original risk/evidence changed")
			}
		})
	}
}
