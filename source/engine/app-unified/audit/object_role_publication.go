package audit

// A finding bound to the protected request argument carries the reason derived
// from that path. The model's proposed text remains in the candidate review.
func objectRoleFindings(scan ScanResult) map[string]Finding {
	paths := make(map[string]Evidence)
	for _, path := range scan.SecurityPaths {
		if path.Category == "CM-G06" && path.Status == storeRolePathMissing &&
			path.StoreRole != nil && path.StoreRole.ObjectInput != nil && len(path.Effects) == 1 {
			paths[path.FindingID] = path.Effects[0]
		}
	}
	findings := make(map[string]Finding, len(paths))
	for _, finding := range scan.Findings {
		if effect, ok := paths[finding.ID]; ok && finding.Category == "CM-G06" &&
			finding.Origin == "RULE" && finding.Evidence == effect && FindingID(finding) == finding.ID {
			findings[finding.ID] = finding
		}
	}
	return findings
}

func retainObjectRoleReasons(scan ScanResult, report *Report) {
	reasons := objectRoleFindings(scan)
	for i, f := range report.Findings {
		original, ok := reasons[f.ID]
		if ok && original.Evidence == f.Evidence && f.Reason != original.Reason {
			report.Findings[i].Reason = original.Reason
			report.Diagnostics = append(report.Diagnostics, Diagnostic{"validator", "HOST_STOREMAP_SOURCE_REASON_RETAINED", f.ID})
		}
	}
}

func validObjectRoleReasons(scan ScanResult, findings []Finding) bool {
	reasons := objectRoleFindings(scan)
	for _, f := range findings {
		if original, ok := reasons[f.ID]; ok {
			if original.Evidence != f.Evidence || original.Reason != f.Reason {
				return false
			}
			delete(reasons, f.ID)
		}
	}
	return len(reasons) == 0
}
