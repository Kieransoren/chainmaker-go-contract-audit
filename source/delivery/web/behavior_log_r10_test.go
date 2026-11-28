package web

import (
	"byns/audit/audit"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Deliberately fabricated checker fixtures, not target execution evidence.
func validBehaviorLog(t *testing.T, report audit.Report) []byte {
	t.Helper()
	log := behaviorProbeLog{Version: "behavior-probe-log/1.0", Kind: "OWNED_FIXTURE_IN_MEMORY_SDK", SourceDigest: report.SourceDigest, Manifest: report.Manifest, Group: "fixture", Compiler: "unit checker fixture, no compilation", DriverHash: audit.Hash([]byte("unit driver")), SDKHash: audit.Hash([]byte("unit SDK")), Limitations: "Fabricated verifier fixture only; not a real target observation"}
	for _, id := range []string{"a", "b"} {
		raw := fmt.Sprintf(`{"probe_id":%q,"application_policy":"RETURN_ONLY_NO_APPLICATION","ordered_sdk_events":[{"sequence":1,"invocation":1,"operation":"GetArgs"},{"sequence":2,"invocation":1,"operation":"Success"}],"invocations":[{"response":{"status":0,"message":"","payload":""}}],"real_ledger_semantics":"UNVERIFIED_NOT_A_CHAIN_OR_SDK_PERSISTENCE_PROOF"}`, id)
		log.Probes = append(log.Probes, behaviorProbe{ID: id, Status: "OBSERVED_EXPECTATION_MATCH", Observation: json.RawMessage(raw)})
	}
	return audit.JSON(log)
}

func TestR10BehaviorLogActuallyReadAndBound(t *testing.T) {
	names := []string{"valid", "missing", "tampered", "source_rehashed", "manifest_rehashed", "count_rehashed", "group_rehashed", "failed_probe", "duplicate_probe", "empty_observation", "wrong_observation_id", "missing_response_status", "panic", "claim_real_chain", "trailing_log", "duplicate_log_key", "duplicate_metadata_key", "legacy", "file_link", "directory_link", "directory", "oversize"}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			source := t.TempDir()
			if e := os.WriteFile(filepath.Join(source, "main.go"), []byte("package p;func f(){}"), 0600); e != nil {
				t.Fatal(e)
			}
			store := audit.Store{Root: t.TempDir()}
			parent, e := audit.Run(context.Background(), store, audit.Request{Path: source, Project: "checker", Mode: "rule"})
			if e != nil {
				t.Fatal(e)
			}
			report, e := audit.Run(context.Background(), store, audit.Request{Path: source, Project: "checker", Mode: "rule", Parent: parent.ID})
			if e != nil {
				t.Fatal(e)
			}
			_, raw, e := store.Load(report.ID)
			if e != nil {
				t.Fatal(e)
			}
			dir, _ := store.Dir(report.ID)
			logData := validBehaviorLog(t, report)
			var log behaviorProbeLog
			if e = json.Unmarshal(logData, &log); e != nil {
				t.Fatal(e)
			}
			record := behaviorValidation{Version: "behavior-validation/2.0", Kind: "OWNED_FIXTURE_IN_MEMORY_SDK", Status: "PASS", ReportID: report.ID, ReportHash: audit.Hash(raw), SourceDigest: report.SourceDigest, Parent: parent.ID, Group: "fixture", Scenarios: 2, TestRecord: "validation/probes.json", TestHash: audit.Hash(logData), Limitations: "fabricated verifier test"}
			modifyObservation := func(key string, value interface{}) {
				var obs map[string]interface{}
				json.Unmarshal(log.Probes[0].Observation, &obs)
				obs[key] = value
				log.Probes[0].Observation, _ = json.Marshal(obs)
			}
			switch name {
			case "source_rehashed":
				log.SourceDigest = audit.Hash([]byte("other source"))
			case "manifest_rehashed":
				log.Manifest.Files[0].SHA256 = audit.Hash([]byte("other file"))
			case "count_rehashed":
				log.Probes = log.Probes[:1]
			case "group_rehashed":
				log.Group = "other"
			case "failed_probe":
				log.Probes[0].Status = "OBSERVED_EXPECTATION_MISMATCH"
			case "duplicate_probe":
				log.Probes[1] = log.Probes[0]
			case "empty_observation":
				log.Probes[0].Observation = json.RawMessage(`{}`)
			case "wrong_observation_id":
				modifyObservation("probe_id", "wrong")
			case "missing_response_status":
				modifyObservation("invocations", []interface{}{map[string]interface{}{"response": map[string]interface{}{"message": "", "payload": ""}}})
			case "panic":
				modifyObservation("invocations", []interface{}{map[string]interface{}{"panic": "failed", "response": map[string]interface{}{"status": 0, "message": "", "payload": ""}}})
			case "claim_real_chain":
				modifyObservation("real_ledger_semantics", "REAL_CHAIN_VERIFIED")
			case "legacy":
				record.Version = "behavior-validation/1.0"
			}
			logData = audit.JSON(log)
			if name == "trailing_log" {
				logData = append(logData, []byte(`{}`)...)
			}
			if name == "duplicate_log_key" {
				compact, _ := json.Marshal(log)
				logData = append(compact[:len(compact)-1], []byte(`,"kind":"OWNED_FIXTURE_IN_MEMORY_SDK"}`)...)
			}
			record.TestHash = audit.Hash(logData)
			if name == "tampered" {
				logData = append(logData, byte(' '))
			}
			logPath := filepath.Join(dir, "validation/probes.json")
			os.MkdirAll(filepath.Dir(logPath), 0700)
			if e = os.WriteFile(logPath, logData, 0600); e != nil {
				t.Fatal(e)
			}
			switch name {
			case "missing":
				os.Remove(logPath)
			case "file_link":
				elsewhere := filepath.Join(t.TempDir(), "probes.json")
				os.WriteFile(elsewhere, logData, 0600)
				os.Remove(logPath)
				if e = os.Symlink(elsewhere, logPath); e != nil {
					t.Skip("symlinks unavailable")
				}
			case "directory_link":
				elsewhere := t.TempDir()
				os.WriteFile(filepath.Join(elsewhere, "probes.json"), logData, 0600)
				os.Remove(logPath)
				os.Remove(filepath.Dir(logPath))
				if e = os.Symlink(elsewhere, filepath.Dir(logPath)); e != nil {
					t.Skip("symlinks unavailable")
				}
			case "directory":
				os.Remove(logPath)
				os.Mkdir(logPath, 0700)
			case "oversize":
				f, e := os.OpenFile(logPath, os.O_WRONLY, 0600)
				if e != nil {
					t.Fatal(e)
				}
				if e = f.Truncate(maxBehaviorLogBytes + 1); e != nil {
					t.Fatal(e)
				}
				f.Close()
			}
			metadata := audit.JSON(record)
			if name == "duplicate_metadata_key" {
				compact, _ := json.Marshal(record)
				metadata = append(compact[:len(compact)-1], []byte(`,"status":"PASS"}`)...)
			}
			if e = os.WriteFile(filepath.Join(dir, "behavior_validation.json"), metadata, 0600); e != nil {
				t.Fatal(e)
			}
			server := New(store, t.TempDir())
			got, code, why := server.behaviorRecord(report, raw)
			if name == "valid" {
				if code != 200 || got.LogVerification == "" {
					t.Fatalf("valid %d %s", code, why)
				}
			} else if code != 409 {
				t.Fatalf("unsafe %s accepted: %d %s", name, code, why)
			}
		})
	}
}
