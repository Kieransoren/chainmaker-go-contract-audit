package audit

// This readonly projection rechecks the operation proof against the stored
// source bytes. It never changes report decisions or approves model prose.
type DelegationView struct {
	CheckID     string                 `json:"check_id"`
	Status      string                 `json:"status"`
	ToolVersion string                 `json:"tool_version"`
	Function    string                 `json:"function"`
	Proof       *ReplayDelegationProof `json:"proof,omitempty"`
}
type DelegationViews struct {
	Version      string           `json:"presentation_version"`
	ReportID     string           `json:"report_id"`
	SourceDigest string           `json:"source_digest"`
	Scope        string           `json:"scope"`
	Bindings     []DelegationView `json:"bindings"`
}

func ReplayDelegationViews(s Snapshot, r Report) DelegationViews {
	out := DelegationViews{Version: "source-delegation-view/1.0", ReportID: r.ID, SourceDigest: r.SourceDigest, Scope: "Rechecked bounded source operations and argument/error bindings only. Report decisions and original bytes are unchanged; model explanations/advice, patches, real SDK and ledger commit remain unverified.", Bindings: []DelegationView{}}
	if r.Quality == nil {
		return out
	}
	bound := s.Digest == r.SourceDigest && Hash(JSON(r.Manifest)) == s.Digest && Hash(JSON(s.Manifest)) == s.Digest
	seen := map[string]int{}
	for _, c := range r.Quality.BusinessChecks {
		seen[c.ID]++
	}
	for _, c := range r.Quality.BusinessChecks {
		if c.Delegation == nil && c.ToolVersion != nestedReplayVersion && c.ToolVersion != replayDelegationVersion {
			continue
		}
		v := DelegationView{CheckID: c.ID, Status: "SOURCE_BINDING_UNAVAILABLE", ToolVersion: c.ToolVersion, Function: c.Function}
		if bound && seen[c.ID] == 1 && c.Delegation != nil && (c.ToolVersion == nestedReplayVersion || c.ToolVersion == replayDelegationVersion) {
			// Comment-origin metadata has its own presentation verifier. It is
			// not part of this operation proof and requires request-local context.
			copySource, copyCheck := s, c
			copySource.replayOrigin237 = false
			copyCheck.Origin237 = nil
			if delegatedReplayCanonical(copySource, copyCheck) {
				v.Status = "SOURCE_RECHECKED_REVIEW_REQUIRED"
				v.Proof = c.Delegation
			}
		}
		out.Bindings = append(out.Bindings, v)
	}
	return out
}
