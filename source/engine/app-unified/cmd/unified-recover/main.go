// Evaluation-only read-only recovery: exact recorded prefix, at most one new
// official request. The production entry remains audit.Run.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"byns/audit/audit"
)

type recoveryTransport struct {
	mu                         sync.Mutex
	base                       http.RoundTripper
	prefix                     []audit.QualityCall
	source, failure, directory string
	index, live                int
	key                        string
}

func writeJSON(path string, value interface{}) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	_, e = f.Write(audit.JSON(value))
	return e
}

func (t *recoveryTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if r.Method != "POST" || r.URL.String() != "https://api.deepseek.com/chat/completions" {
		return nil, fmt.Errorf("RECOVERY_OFFICIAL_ROUTE_ONLY")
	}
	body, e := io.ReadAll(io.LimitReader(r.Body, 128*1024+1))
	r.Body.Close()
	if e != nil || len(body) > 128*1024 {
		return nil, fmt.Errorf("RECOVERY_REQUEST_LIMIT")
	}
	if t.index < len(t.prefix) {
		c := t.prefix[t.index]
		if audit.Hash(body) != c.RequestSHA || c.Error != "" || !c.Usage.CostKnownUSD || !json.Valid([]byte(c.RawOutput)) {
			return nil, fmt.Errorf("RECOVERY_PREFIX_NOT_EXACT")
		}
		t.index++
		envelope := audit.JSON(map[string]interface{}{"choices": []map[string]interface{}{{"finish_reason": "stop", "message": map[string]string{"content": c.RawOutput}}}, "usage": map[string]int{"prompt_tokens": c.Usage.InputTokens, "completion_tokens": c.Usage.OutputTokens}})
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(envelope)), Request: r}, nil
	}
	if t.index != len(t.prefix) || t.live != 0 {
		return nil, fmt.Errorf("RECOVERY_EXTRA_REQUEST_FORBIDDEN")
	}
	var packet struct {
		Model    string `json:"model"`
		Max      int    `json:"max_tokens"`
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
	}
	if json.Unmarshal(body, &packet) != nil || len(packet.Messages) != 2 || packet.Model != "deepseek-flash" || packet.Max != 1800 || r.Header.Get("Authorization") != "Bearer "+t.key {
		return nil, fmt.Errorf("RECOVERY_PACKET_INVALID")
	}
	var data struct {
		Witness    audit.ReviewBindingRecoveryWitness197 `json:"decision_binding_recovery"`
		Candidates []struct {
			ID string `json:"candidate_id"`
		} `json:"candidates"`
	}
	if json.Unmarshal([]byte(packet.Messages[1].Content), &data) != nil {
		return nil, fmt.Errorf("RECOVERY_WITNESS_INVALID")
	}
	w := data.Witness
	last := t.prefix[len(t.prefix)-1]
	if w.Policy != audit.ReviewBindingRecoveryPolicy197 || w.Actor != "HOST_SOURCE_VERIFIER" || w.SourceDigest != t.source || w.Error != t.failure || w.RequestSHA != last.RequestSHA || w.ResponseSHA != audit.Hash([]byte(last.RawOutput)) || len(w.CandidateIDs) != len(data.Candidates) || len(w.CandidateIDs) == 0 {
		return nil, fmt.Errorf("RECOVERY_WITNESS_MISMATCH")
	}
	for i, c := range data.Candidates {
		if c.ID != w.CandidateIDs[i] {
			return nil, fmt.Errorf("RECOVERY_CANDIDATE_MISMATCH")
		}
	}
	if len(packet.Messages[0].Content)+len(packet.Messages[1].Content) > 48000 {
		return nil, fmt.Errorf("RECOVERY_COMPLETE_CONTEXT_LIMIT")
	}
	// Persist intent BEFORE any network operation. Neither this transport nor
	// the wrapper retries a request with unknown outcome.
	if e = writeJSON(filepath.Join(t.directory, "new-request.json"), map[string]interface{}{"request_sha256": audit.Hash(body), "body": json.RawMessage(body), "source_digest": t.source, "policy": w.Policy, "scope": "ONE_NEW_PROVIDER_ATTEMPT; RECORDED_PREFIX_IS_NOT_BILLED_AGAIN"}); e != nil {
		return nil, fmt.Errorf("RECOVERY_INTENT_SAVE_FAILED")
	}
	t.live++
	t.index++
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	start := time.Now()
	response, e := t.base.RoundTrip(r)
	if e != nil {
		_ = writeJSON(filepath.Join(t.directory, "new-response.json"), map[string]interface{}{"status": "TRANSPORT_FAILED_OUTCOME_UNKNOWN", "elapsed_ms": time.Since(start).Milliseconds(), "retry": false})
		return nil, fmt.Errorf("RECOVERY_NETWORK_FAILED_NO_RETRY")
	}
	raw, readErr := io.ReadAll(io.LimitReader(response.Body, 1024*1024+1))
	response.Body.Close()
	if readErr != nil || len(raw) > 1024*1024 {
		_ = writeJSON(filepath.Join(t.directory, "new-response.json"), map[string]interface{}{"status": "RESPONSE_READ_FAILED_OUTCOME_UNKNOWN", "http_status": response.StatusCode, "retry": false})
		return nil, fmt.Errorf("RECOVERY_RESPONSE_LIMIT_NO_RETRY")
	}
	clean := bytes.ReplaceAll(raw, []byte(t.key), []byte("[REDACTED]"))
	if e = writeJSON(filepath.Join(t.directory, "new-response.json"), map[string]interface{}{"http_status": response.StatusCode, "elapsed_ms": time.Since(start).Milliseconds(), "provider_response_raw": string(clean), "retry": false}); e != nil {
		return nil, fmt.Errorf("RECOVERY_RESPONSE_SAVE_FAILED_NO_RETRY")
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run() error {
	id := flag.String("case-id", "", "pinned original196 failure case")
	out := flag.String("out", "", "new exclusive output directory")
	flag.Parse()
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" || *out == "" || (*id != "73c99885fb17" && *id != "f93f9d8c6568") {
		return fmt.Errorf("RECOVERY_ARGUMENTS_REQUIRED")
	}
	key := os.Getenv("AUDIT_DEEPSEEK_KEY")
	if !strings.HasPrefix(key, "sk-") || strings.ContainsAny(key, "\r\n") {
		return fmt.Errorf("RECOVERY_HOST_KEY_REQUIRED")
	}
	config, e := audit.DeepSeekConfig(key)
	if e != nil {
		return e
	}
	var freeze struct {
		Files map[string]string `json:"files"`
	}
	raw, e := os.ReadFile(filepath.Join(root, "outputs/quality-v1.9.7/freeze.json"))
	if e != nil || json.Unmarshal(raw, &freeze) != nil {
		return fmt.Errorf("RECOVERY_FREEZE_REQUIRED")
	}
	for n, h := range freeze.Files {
		raw, e = os.ReadFile(filepath.Join(root, filepath.FromSlash(n)))
		if e != nil || audit.Hash(raw) != h {
			return fmt.Errorf("RECOVERY_FROZEN_FILE_CHANGED:%s", n)
		}
	}
	var diagnostic struct {
		Rows []struct {
			ID    string `json:"case_id"`
			Path  string `json:"original_result_path"`
			SHA   string `json:"original_result_sha256"`
			Error string `json:"error"`
		} `json:"rows"`
	}
	raw, e = os.ReadFile(filepath.Join(root, "outputs/quality-v1.9.7/preimplementation-diagnostic.json"))
	if e != nil || json.Unmarshal(raw, &diagnostic) != nil {
		return fmt.Errorf("RECOVERY_DIAGNOSTIC_REQUIRED")
	}
	var parent audit.Report
	failure := ""
	for _, row := range diagnostic.Rows {
		if row.ID != *id {
			continue
		}
		raw, e = os.ReadFile(filepath.Join(root, filepath.FromSlash(row.Path)))
		if e != nil || audit.Hash(raw) != row.SHA {
			return fmt.Errorf("RECOVERY_PARENT_CHANGED")
		}
		var recorded struct {
			Tasks []struct {
				ID     string       `json:"case_id"`
				Report audit.Report `json:"report"`
			} `json:"tasks"`
		}
		if json.Unmarshal(raw, &recorded) != nil {
			return fmt.Errorf("RECOVERY_PARENT_INVALID")
		}
		for _, task := range recorded.Tasks {
			if task.ID == *id {
				parent = task.Report
				failure = row.Error
			}
		}
	}
	if parent.Quality == nil || parent.Quality.Execution != "PARTIAL" || len(parent.Quality.Calls) != 2 || failure == "" {
		return fmt.Errorf("RECOVERY_PARENT_NOT_SUPPORTED")
	}
	var manifest []struct {
		ID    string            `json:"case_id"`
		Path  string            `json:"path"`
		Files map[string]string `json:"files"`
	}
	raw, e = os.ReadFile(filepath.Join(root, "outputs/quality-v1.9.6-stages/public-manifest.json"))
	if e != nil || json.Unmarshal(raw, &manifest) != nil {
		return fmt.Errorf("RECOVERY_MANIFEST_REQUIRED")
	}
	source := ""
	for _, item := range manifest {
		if item.ID != *id {
			continue
		}
		source = filepath.Join(root, filepath.FromSlash(item.Path))
		snapshot, se := audit.SnapshotDir(source)
		if se != nil || snapshot.Digest != parent.SourceDigest {
			return fmt.Errorf("RECOVERY_SOURCE_CHANGED")
		}
		for _, f := range snapshot.Manifest.Files {
			if item.Files[f.Path] != f.SHA256 {
				return fmt.Errorf("RECOVERY_SOURCE_FILE_CHANGED")
			}
		}
	}
	if source == "" {
		return fmt.Errorf("RECOVERY_SOURCE_MISSING")
	}
	if e = os.Mkdir(*out, 0700); e != nil {
		return fmt.Errorf("RECOVERY_NEW_DIRECTORY_REQUIRED")
	}
	base := http.DefaultTransport.(*http.Transport).Clone()
	defer base.CloseIdleConnections()
	transport := &recoveryTransport{base: base, prefix: parent.Quality.Calls, source: parent.SourceDigest, failure: failure, directory: *out, key: key}
	old := http.DefaultTransport
	http.DefaultTransport = transport
	defer func() { http.DefaultTransport = old }()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	begin := time.Now()
	report, runErr := audit.Run(ctx, audit.Store{Root: filepath.Join(*out, "store")}, audit.Request{Path: source, Project: *id, Version: "v197-source-bound-recovery", Mode: "audit", Model: config})
	value := map[string]interface{}{"case_id": *id, "parent_report_id": parent.ID, "original_execution": parent.Quality.Execution, "report": report, "recorded_prefix_requests": transport.index - transport.live, "new_provider_attempts": transport.live, "recovery_wall_ms": time.Since(begin).Milliseconds(), "new_paid_usage": nil, "scope": "OLD_PAID_PREFIX_REPLAY_PLUS_AT_MOST_ONE_NEW_CORRECTION; NOT_FRESH_END_TO_END_LATENCY_OR_SEMANTIC_APPROVAL"}
	if report.Quality != nil && len(report.Quality.Calls) > 2 {
		value["new_paid_usage"] = report.Quality.Calls[2].Usage
	}
	if runErr != nil {
		value["error"] = "AUDIT_RUN_FAILED"
	}
	if e = writeJSON(filepath.Join(*out, "result.json"), value); e != nil {
		return e
	}
	if runErr != nil || transport.live != 1 {
		return fmt.Errorf("RECOVERY_NOT_COMPLETED_SEE_SAVED_RESULT")
	}
	fmt.Println("SAVED_SOURCE_BOUND_RECOVERY_RESULT")
	return nil
}
