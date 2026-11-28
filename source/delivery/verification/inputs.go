package verification

import (
	"byns/audit/audit"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

type File struct {
	Path string `json:"path"`
	Data []byte `json:"data_base64"`
}

type Options struct {
	SourceDigest string
	CurrentRules bool
}
type Result struct {
	audit.Verification
	ReportIntegrity string `json:"report_integrity"`
}

// MaxUploadEntries bounds staging work, including helper module files.
const MaxUploadEntries = 256

var ErrSourceLimit = errors.New("SOURCE_LIMIT")

func UploadDigest(raw json.RawMessage) (string, error) {
	if !utf8.Valid(raw) {
		return "", fmt.Errorf("INVALID_SOURCE_JSON")
	}
	var files []File
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&files); err != nil {
		return "", err
	}
	return FilesDigest(files)
}

// FilesDigest stages only portable, unambiguous paths. The existing scanner
// owns snapshot, policy, and hashing semantics. The upload contains only
// files participating in that snapshot, so never silently accept a dropped file.
func FilesDigest(files []File) (string, error) {
	if len(files) == 0 {
		return "", fmt.Errorf("EMPTY_SOURCE")
	}
	if len(files) > MaxUploadEntries {
		return "", ErrSourceLimit
	}
	type entry struct {
		path string
		file bool
	}
	seen := map[string]entry{}
	var budget audit.InputBudget
	goCount := 0
	for _, f := range files {
		if !audit.SafeRelative(f.Path) || len(f.Path) > 1024 || f.Data == nil {
			return "", fmt.Errorf("INVALID_SOURCE_FILE")
		}
		parts := strings.Split(f.Path, "/")
		for i, part := range parts {
			if !portableSegment(part) {
				return "", fmt.Errorf("INVALID_SOURCE_PATH")
			}
			p := strings.Join(parts[:i+1], "/")
			key := strings.ToLower(p)
			leaf := i == len(parts)-1
			if old, ok := seen[key]; ok && (leaf || old.file || old.path != p) {
				return "", fmt.Errorf("AMBIGUOUS_SOURCE_PATH")
			}
			seen[key] = entry{p, leaf}
		}
		if !utf8.Valid(f.Data) || bytes.IndexByte(f.Data, 0) >= 0 {
			return "", fmt.Errorf("INVALID_SOURCE_ENCODING")
		}
		if strings.HasSuffix(f.Path, ".go") {
			goCount++
		}
		if !budget.Add(f.Path, int64(len(f.Data))) || goCount > audit.MaxFiles {
			return "", ErrSourceLimit
		}
	}
	dir, err := os.MkdirTemp("", "audit-verify-source-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	for _, f := range files {
		if err = audit.AtomicWrite(filepath.Join(dir, filepath.FromSlash(f.Path)), f.Data); err != nil {
			return "", err
		}
	}
	snapshot, err := audit.SnapshotDir(dir)
	if err != nil {
		return "", err
	}
	if len(snapshot.Manifest.Files) != len(files) {
		return "", fmt.Errorf("IGNORED_SOURCE_FILE")
	}
	return snapshot.Digest, nil
}

func portableSegment(s string) bool {
	if len(s) > 255 || strings.TrimRight(s, ". ") != s || strings.ContainsAny(s, `<>:"\|?*`) || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return false
	}
	stem := strings.ToUpper(strings.TrimRight(strings.SplitN(s, ".", 2)[0], " "))
	switch stem {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return false
	}
	return !(strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) ||
		!strings.Contains("|1|2|3|4|5|6|7|8|9|¹|²|³|", "|"+stem[3:]+"|")
}

// Apply never turns an invalid/unavailable/domain-mismatched report into a match.
// ReportIntegrity preserves the original byte/ledger result separately.
func Apply(base audit.Verification, raw []byte, options Options) Result {
	result := Result{Verification: base, ReportIntegrity: base.Status}
	if options.SourceDigest != "" {
		result.Source = "NOT_CHECKED"
	}
	if options.CurrentRules {
		result.Rules = "NOT_CHECKED"
	}
	if base.Status != "MATCH" && base.Status != "MOCK_MATCH" {
		return result
	}
	var report audit.Report
	if audit.DecodeReport(raw, &report) != nil {
		result.Status, result.ReportIntegrity, result.Message = "INVALID", "INVALID", "invalid report schema/ID/manifest"
		return result
	}
	mismatch := false
	if options.SourceDigest != "" {
		result.Source = "MATCH"
		if !audit.DigestOK(options.SourceDigest) || report.SourceDigest != options.SourceDigest {
			result.Source = "MISMATCH"
			mismatch = true
		}
	}
	if options.CurrentRules {
		result.Rules = "MATCH"
		if report.RulesetID != "chainmaker-go" || report.RulesetVersion != audit.RuleVersion || report.RuleDigest != audit.RuleDigest() || report.EngineDigest != audit.EngineDigest() {
			result.Rules = "MISMATCH"
			mismatch = true
		}
	}
	if mismatch {
		result.Status = "MISMATCH"
		result.Message = "report bytes match, but supplied source or current local rules/engine differ; audit accuracy is not established"
	}
	return result
}
