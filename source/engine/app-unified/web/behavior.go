package web

import (
	"byns/audit/audit"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
)

// This attachment reports owned-fixture tests, never arbitrary-code execution or chain verification.
type behaviorValidation struct {
	Version      string `json:"version"`
	Kind         string `json:"kind"`
	Status       string `json:"status"`
	ReportID     string `json:"report_id"`
	ReportHash   string `json:"report_hash"`
	SourceDigest string `json:"source_digest"`
	Parent       string `json:"parent_report_id"`
	Group        string `json:"scenario_group"`
	Scenarios    int    `json:"scenario_count"`
	TestRecord   string `json:"test_record"`
	TestHash     string `json:"test_record_sha256"`
	Limitations  string `json:"limitations"`
}

func (s *Server) behaviorRecord(report audit.Report, raw []byte) (behaviorValidation, int, string) {
	var record behaviorValidation
	dir, err := s.Store.Dir(report.ID)
	if err != nil {
		return record, 400, "INVALID_REPORT_ID"
	}
	path := filepath.Join(dir, "behavior_validation.json")
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return record, 404, "NO_LOCAL_VALIDATION"
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 65536 {
		return record, 409, "INVALID_LOCAL_VALIDATION"
	}
	f, err := os.Open(path)
	if err != nil {
		return record, 409, "INVALID_LOCAL_VALIDATION"
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(data) > 65536 {
		return record, 409, "INVALID_LOCAL_VALIDATION"
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var extra interface{}
	if decoder.Decode(&record) != nil || decoder.Decode(&extra) != io.EOF {
		return record, 409, "INVALID_LOCAL_VALIDATION"
	}
	if record.Version != "behavior-validation/1.0" || record.Kind != "OWNED_FIXTURE_IN_MEMORY_SDK" || record.Status != "PASS" || record.ReportID != report.ID || record.ReportHash != audit.Hash(raw) || record.SourceDigest != report.SourceDigest || record.Parent != report.Parent || !audit.ValidID(record.Parent) || record.Scenarios <= 0 || record.Scenarios > 10000 || !audit.DigestOK(record.TestHash) || !audit.SafeRelative(record.TestRecord) {
		return record, 409, "VALIDATION_BINDING_MISMATCH"
	}
	return record, 200, ""
}
