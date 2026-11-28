package web

import (
	"byns/audit/audit"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Local records are source/hash bound, not independent attestations or reruns.
type behaviorValidation struct {
	Version         string `json:"version"`
	Kind            string `json:"kind"`
	Status          string `json:"status"`
	ReportID        string `json:"report_id"`
	ReportHash      string `json:"report_hash"`
	SourceDigest    string `json:"source_digest"`
	Parent          string `json:"parent_report_id"`
	Group           string `json:"scenario_group"`
	Scenarios       int    `json:"scenario_count"`
	TestRecord      string `json:"test_record"`
	TestHash        string `json:"test_record_sha256"`
	Limitations     string `json:"limitations"`
	LogVerification string `json:"log_verification,omitempty"`
}
type behaviorProbeLog struct {
	Version      string          `json:"version"`
	Kind         string          `json:"kind"`
	SourceDigest string          `json:"source_digest"`
	Manifest     audit.Manifest  `json:"source_manifest"`
	Group        string          `json:"scenario_group"`
	Compiler     string          `json:"compiler"`
	DriverHash   string          `json:"driver_sha256"`
	SDKHash      string          `json:"sdk_substitute_sha256"`
	Limitations  string          `json:"limitations"`
	Probes       []behaviorProbe `json:"probes"`
}
type behaviorProbe struct {
	ID          string          `json:"probe_id"`
	Status      string          `json:"status"`
	Observation json.RawMessage `json:"observation"`
}

const maxBehaviorLogBytes = 8 * 1024 * 1024

// A checked relative path is rooted at this report, never the project or cwd.
// Reject link components and nonregular files; bind the opened file identity.
func behaviorFile(dir, name string, limit int64) ([]byte, error) {
	if !audit.SafeRelative(name) {
		return nil, fmt.Errorf("UNSAFE_PATH")
	}
	current := dir
	base, e := os.Lstat(current)
	if e != nil || !base.IsDir() || base.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("UNSAFE_ROOT")
	}
	parts := strings.Split(name, "/")
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, e := os.Lstat(current)
		if e != nil {
			return nil, fmt.Errorf("MISSING")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("LINK")
		}
		if i < len(parts)-1 {
			if !info.IsDir() {
				return nil, fmt.Errorf("NOT_DIRECTORY")
			}
			continue
		}
		if !info.Mode().IsRegular() || info.Size() > limit {
			return nil, fmt.Errorf("SIZE_OR_TYPE")
		}
		f, e := os.Open(current)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		opened, e := f.Stat()
		if e != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
			return nil, fmt.Errorf("FILE_CHANGED")
		}
		data, e := io.ReadAll(io.LimitReader(f, limit+1))
		if e != nil || int64(len(data)) > limit {
			return nil, fmt.Errorf("READ_LIMIT")
		}
		after, e := f.Stat()
		if e != nil || after.Size() != opened.Size() || !after.ModTime().Equal(opened.ModTime()) {
			return nil, fmt.Errorf("FILE_CHANGED")
		}
		return data, nil
	}
	return nil, fmt.Errorf("MISSING")
}

func behaviorJSON(data []byte, value interface{}) error {
	// encoding/json otherwise accepts duplicate object keys. Limit nesting too.
	check := json.NewDecoder(bytes.NewReader(data))
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 64 {
			return fmt.Errorf("JSON_DEPTH")
		}
		token, e := check.Token()
		if e != nil {
			return e
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for check.More() {
				key, e := check.Token()
				if e != nil {
					return e
				}
				s, ok := key.(string)
				if !ok || seen[s] {
					return fmt.Errorf("DUPLICATE_JSON_KEY")
				}
				seen[s] = true
				if e = walk(depth + 1); e != nil {
					return e
				}
			}
		case '[':
			for check.More() {
				if e = walk(depth + 1); e != nil {
					return e
				}
			}
		default:
			return fmt.Errorf("JSON_DELIMITER")
		}
		_, e = check.Token()
		return e
	}
	if e := walk(0); e != nil {
		return e
	}
	if _, e := check.Token(); e != io.EOF {
		return fmt.Errorf("TRAILING_JSON")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	return d.Decode(value)
}

func behaviorObservation(raw json.RawMessage, id string) bool {
	var header struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(raw, &header) == nil && header.Version == "source-invocation-observation/1.0" {
		return behaviorSourceInvocation(raw, id)
	}
	var o struct {
		ID     string `json:"probe_id"`
		Policy string `json:"application_policy"`
		Events []struct {
			Sequence   int    `json:"sequence"`
			Invocation int    `json:"invocation"`
			Operation  string `json:"operation"`
		} `json:"ordered_sdk_events"`
		Invocations []struct {
			Panic    string `json:"panic"`
			Response struct {
				Status  *int            `json:"status"`
				Message *string         `json:"message"`
				Payload json.RawMessage `json:"payload"`
			} `json:"response"`
		} `json:"invocations"`
		RealLedger string `json:"real_ledger_semantics"`
	}
	// Keep fixture-specific raw values/state. Validate this envelope without
	// reexecuting a target or independently judging the expected results.
	if json.Unmarshal(raw, &o) != nil || o.ID != id || len(o.Events) == 0 || len(o.Events) > 10000 || len(o.Invocations) < 1 || len(o.Invocations) > 2 || o.RealLedger != "UNVERIFIED_NOT_A_CHAIN_OR_SDK_PERSISTENCE_PROOF" {
		return false
	}
	if o.Policy != "RETURN_ONLY_NO_APPLICATION" && o.Policy != "APPLY_SUCCESSFUL_WRITES_TO_ISOLATED_MAP" {
		return false
	}
	ends := map[int]string{}
	last := 0
	for n, e := range o.Events {
		if e.Sequence != n+1 || e.Invocation < 1 || e.Invocation > len(o.Invocations) || e.Invocation < last {
			return false
		}
		last = e.Invocation
		switch e.Operation {
		case "GetArgs", "GetState", "PutState", "GetSenderPk", "GetSenderOrgId", "Success", "Error":
		default:
			return false
		}
		if ends[e.Invocation] != "" {
			return false
		}
		if e.Operation == "Success" || e.Operation == "Error" {
			ends[e.Invocation] = e.Operation
		}
	}
	for i, inv := range o.Invocations {
		if inv.Panic != "" || ends[i+1] == "" || inv.Response.Status == nil || inv.Response.Message == nil || len(inv.Response.Payload) == 0 || (*inv.Response.Status != 0 && *inv.Response.Status != 1) {
			return false
		}
		if (ends[i+1] == "Success") != (*inv.Response.Status == 0) {
			return false
		}
	}
	return true
}

func (s *Server) behaviorRecord(report audit.Report, raw []byte) (behaviorValidation, int, string) {
	var record behaviorValidation
	dir, e := s.Store.Dir(report.ID)
	if e != nil {
		return record, 400, "INVALID_REPORT_ID"
	}
	if _, e = os.Lstat(filepath.Join(dir, "behavior_validation.json")); os.IsNotExist(e) {
		return record, 404, "NO_LOCAL_VALIDATION"
	}
	data, e := behaviorFile(dir, "behavior_validation.json", 65536)
	if e != nil || behaviorJSON(data, &record) != nil {
		return record, 409, "INVALID_LOCAL_VALIDATION"
	}
	if record.Version == "behavior-validation/1.0" {
		return record, 409, "LEGACY_VALIDATION_LOG_UNVERIFIED"
	}
	if record.Version != "behavior-validation/2.0" || record.Kind != "OWNED_FIXTURE_IN_MEMORY_SDK" || record.Status != "PASS" || record.ReportID != report.ID || record.ReportHash != audit.Hash(raw) || record.SourceDigest != report.SourceDigest || record.Parent != report.Parent || !audit.ValidID(record.Parent) || record.Scenarios <= 0 || record.Scenarios > 10000 || !audit.DigestOK(record.TestHash) || !audit.SafeRelative(record.TestRecord) || strings.TrimSpace(record.Limitations) == "" {
		return record, 409, "VALIDATION_BINDING_MISMATCH"
	}
	logData, e := behaviorFile(dir, record.TestRecord, maxBehaviorLogBytes)
	if e != nil {
		return record, 409, "VALIDATION_LOG_UNAVAILABLE"
	}
	if audit.Hash(logData) != record.TestHash {
		return record, 409, "VALIDATION_LOG_HASH_MISMATCH"
	}
	var log behaviorProbeLog
	if behaviorJSON(logData, &log) != nil {
		return record, 409, "INVALID_VALIDATION_LOG"
	}
	if log.Version != "behavior-probe-log/1.0" || log.Kind != record.Kind || log.SourceDigest != report.SourceDigest || !bytes.Equal(audit.JSON(log.Manifest), audit.JSON(report.Manifest)) || audit.Hash(audit.JSON(log.Manifest)) != report.SourceDigest || log.Group != record.Group || strings.TrimSpace(log.Compiler) == "" || len(log.Compiler) > 128 || !audit.DigestOK(log.DriverHash) || !audit.DigestOK(log.SDKHash) || strings.TrimSpace(log.Limitations) == "" || len(log.Probes) != record.Scenarios {
		return record, 409, "VALIDATION_LOG_SOURCE_OR_SCOPE_MISMATCH"
	}
	seen := map[string]bool{}
	for _, probe := range log.Probes {
		if probe.ID == "" || len(probe.ID) > 128 || seen[probe.ID] || probe.Status != "OBSERVED_EXPECTATION_MATCH" || !behaviorObservation(probe.Observation, probe.ID) {
			return record, 409, "VALIDATION_LOG_PROBE_INVALID"
		}
		seen[probe.ID] = true
	}
	record.LogVerification = "REPORT_SOURCE_AND_LOG_HASH_BOUND_NOT_REEXECUTED_OR_INDEPENDENTLY_ATTESTED"
	return record, 200, ""
}
