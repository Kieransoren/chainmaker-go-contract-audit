package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestScopedDiscoveryPackageRecoversAndReplaysSameBytes(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "lib"), 0700); err != nil {
		t.Fatal(err)
	}
	var large strings.Builder
	large.WriteString("package lib\n\nfunc Value() int { return 42 }\n")
	for i := 0; i < 65; i++ {
		fmt.Fprintf(&large, "\n// description %d %s\nfunc helper%d() int { return Value() }\n", i, strings.Repeat("x", 1050), i)
	}
	for name, text := range map[string]string{
		"go.mod":     "module example\ngo 1.18\n",
		"main.go":    "package main\nimport \"example/lib\"\nfunc main() { _ = lib.Value() }\n",
		"lib/lib.go": large.String(),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var packets, fullRequests int32
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var message struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&message); err != nil || len(message.Messages) != 2 {
			t.Error("cannot decode actual model request", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		prompt, input := message.Messages[0].Content, message.Messages[1].Content
		if prompt == scopedPromptForPackage(scopedPacketPrompt(discoveryPacket{indexed:true, eligibleOnly:true}), true) {
			atomic.AddInt32(&packets, 1)
			var packet indexedDiscoveryPacket
			if err := json.Unmarshal([]byte(input), &packet); err != nil || len(packet.Primary) == 0 ||
				len(prompt)+len(input) > qualityInputByteLimit {
				t.Error("invalid scoped model request", err)
			}
			for _, span := range packet.Primary {
                var source strings.Builder
                for _, line := range strings.SplitAfter(span.NumberedSource, "\n") {
                    _, text, _ := strings.Cut(line, "\t")
                    source.WriteString(text)
                }
                if span.File != "lib/lib.go" || span.Digest != Hash([]byte(source.String())) {
					t.Error("packet crossed package scope or changed the source")
				}
			}
		} else {
			atomic.AddInt32(&fullRequests, 1)
			var full struct {
				Files []struct{ Path string } `json:"files"`
			}
			if err := json.Unmarshal([]byte(input), &full); err != nil || len(full.Files) != 1 || full.Files[0].Path != "main.go" {
				t.Error("the full-source payload should contain only the small root package", err)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"content":"{\"findings\":[]}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":7,"completion_tokens":2}}`)
	}))
	defer model.Close()

	source, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	store := Store{Root: t.TempDir()}
	config := qualityTestConfig()
	config.Endpoint = model.URL
	request := Request{Path: dir, Project: "package-discovery", Mode: "audit", Model: config, CheckpointID: NewID()}
	report, err := runUnified(context.Background(), store, request, callQualityJSON)
	if err != nil {
		t.Fatal(err)
	}
	n := int(atomic.LoadInt32(&packets))
	if n < 2 || n > maxDiscoveryPackets || atomic.LoadInt32(&fullRequests) != 1 || report.Usage.Requests != n+1 ||
		report.Quality.Execution != "PARTIAL" || len(report.Quality.Packages) != 2 {
		t.Fatalf("packets=%d, full=%d, usage=%d, state=%s", n, fullRequests, report.Usage.Requests, report.Quality.Execution)
	}
	packageReport := report.Quality.Packages[1]
	if packageReport.Directory != "lib" || len(packageReport.Quality.DiscoveryPackets) != n || packageReport.AIStatus != "OK" {
		t.Fatal("large package did not complete bounded discovery")
	}
	for _, diagnostic := range packageReport.Diagnostics {
		if diagnostic.Code == "PACKAGE_STAGE_INTERRUPTED" {
			t.Fatal("a recovered package failed its own finalization", diagnostic)
		}
	}
	var covered strings.Builder
	for _, packet := range packageReport.Quality.DiscoveryPackets {
		if packet.Status != "RECEIVED" {
			t.Fatal("an expected packet was not received")
		}
		for _, span := range packet.Primary {
			covered.WriteString(large.String()[span.Start:span.End])
		}
	}
	if covered.String() != large.String() {
		t.Fatal("the primary packet ranges do not reconstruct the package source")
	}
	if _, _, err := store.Load(report.ID); err != nil {
		t.Fatal("stored package packet receipts failed validation", err)
	}
	request.ResumeCheckpoint = true
	replayed, err := runUnified(context.Background(), store, request, callQualityJSON)
	if err != nil || replayed.Usage.Requests != 0 || int(atomic.LoadInt32(&packets)) != n || atomic.LoadInt32(&fullRequests) != 1 {
		t.Fatalf("checkpoint made an additional request or failed: %v", err)
	}
	for i, call := range report.Quality.Calls {
		if call.Stage != scopedDiscoveryStage {
			continue
		}
		report.Quality.Calls[i].PackageDirectory = "."
		if err := validateReportEffectScopes(source, report); err == nil {
			t.Fatal("orphaned package call passed read-time validation")
		}
		report.Quality.Calls[i] = call
		break
	}
	packageReport.Quality.DiscoveryPackets[0].Primary[0].Digest = strings.Repeat("0", 64)
	if err := validateReportEffectScopes(source, report); err == nil {
		t.Fatal("tampered packet evidence passed read-time validation")
	}
}

func TestScopedDiscoveryPackageRejectsPreviouslyDispatchedCalls(t *testing.T) {
	call := QualityCall{Stage: "discovery", Error: discoveryInputTooLarge}
	if !undispatchedDiscoveryRefusal(call) {
		t.Fatal("zero-request refusal was not recognized")
	}
	call.Usage.Requests = 1
	if undispatchedDiscoveryRefusal(call) {
		t.Fatal("a dispatched request may not trigger the fallback")
	}
	call.Usage.Requests, call.RequestSHA = 0, "recorded"
	if undispatchedDiscoveryRefusal(call) {
		t.Fatal("a request with recorded transport payload may not trigger the fallback")
	}
}
