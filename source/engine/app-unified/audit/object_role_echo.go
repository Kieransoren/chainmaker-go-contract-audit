package audit

import "bytes"

type ObjectRoleEcho struct {
	DraftNumber int          `json:"draft_number"`
	FindingID   string       `json:"finding_id"`
	Draft       ModelFinding `json:"draft"`
}

// Identify copied claims without assigning their unlocated quote to any of the
// repeated lines. The existing rule's anchor remains the published evidence.
func objectRoleEchoID(scan ScanResult, source Snapshot, raw ModelFinding) string {
	e := raw.Evidence
	if raw.Category != "CM-G06" || e.File == "" || e.Quote == "" || e.Start != 0 || e.End != 0 ||
		e.StartLine != 0 || e.EndLine != 0 || raw.Reason == "" || raw.Preconditions == "" || raw.Suggestion == "" {
		return ""
	}
	var matched string
	for _, f := range objectRoleFindings(scan) {
		if e.File != f.Evidence.File || e.Quote != f.Evidence.Quote || raw.Reason != f.Reason ||
			raw.Preconditions != f.Preconditions || raw.Suggestion != f.Suggestion ||
			ValidateEvidence(source, f.Evidence) != nil {
			continue
		}
		if matched != "" {
			return ""
		}
		matched = f.ID
	}
	if matched == "" {
		return ""
	}
	for _, file := range source.Manifest.Files {
		if file.Path == e.File && bytes.Count(file.Data, []byte(e.Quote)) > 1 {
			return matched
		}
	}
	return ""
}

func validObjectRoleEchoes(scan ScanResult, source Snapshot, version string, echoes []ObjectRoleEcho) bool {
	if len(echoes) == 0 {
		return true
	}
	if !usesObjectRoleEchoes(version) || len(echoes) > 20 {
		return false
	}
	last := 0
	for _, echo := range echoes {
		if echo.DraftNumber <= last || echo.DraftNumber > 20 || echo.FindingID == "" ||
			objectRoleEchoID(scan, source, echo.Draft) != echo.FindingID {
			return false
		}
		last = echo.DraftNumber
	}
	return true
}
