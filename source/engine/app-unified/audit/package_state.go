package audit

const packageStateEvidenceMissing = "SCOPED_PACKAGE_STATE_EVIDENCE_REQUIRED"

// This inventory only covers the supplied package. Absence prevents a scoped
// draft from being forwarded as a package-state finding. Its original text and
// evidence remain available for review of imports and durability requirements.
func hasNoDeclaredPackageState(s Snapshot) bool {
	_, files, ok := sdkPathFunctions194(s)
	if !ok {
		return false
	}
	scope := inspectVariableScope(files)
	return scope != nil && len(scope.PackageVars) == 0
}
