package audit

type authoritySourceLocation struct {
	File      string `json:"file"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
}

type authoritySourceObservation struct {
	Entry           string                    `json:"entry"`
	PolicyGuard     string                    `json:"declared_guard"`
	SDKVersion      string                    `json:"sdk_version"`
	IdentityMethod  string                    `json:"identity_method"`
	IdentityScope   string                    `json:"identity_scope"`
	Identity        authoritySourceLocation   `json:"identity"`
	ComparedRole    authoritySourceLocation   `json:"compared_role"`
	DenyBeforeWrite authoritySourceLocation   `json:"deny_before_write"`
	Writes          []authoritySourceLocation `json:"observed_writes"`
	RoleJSONField   string                    `json:"role_json_field,omitempty"`
	RoleRead        *authoritySourceLocation  `json:"role_read,omitempty"`
}

type authoritySourceContext struct {
	Scope        string                       `json:"scope"`
	Observations []authoritySourceObservation `json:"observations"`
}

func authorityLocation(e Evidence) authoritySourceLocation {
	return authoritySourceLocation{e.File, e.StartLine, e.EndLine}
}

// These are existing source observations without confirmed finding IDs. The
// model gets compact locations into its supplied source, not synthetic claims.
func sourceAuthorityContext(s Snapshot, paths []SecurityPath) authoritySourceContext {
	context := authoritySourceContext{Scope: "CM-G06 applies to an entry declared in business_policy and the effects reachable from that entry. These source paths already perform the shown organization check before their observed write. To allege a defect, cite conflicting source on the same policy and path or an independently supported reachable path. A pending status, another handler, or the SDK write alone does not establish a finding. Actual initialization, deployment state and omitted paths remain open."}
	for _, row := range paths {
		guard := s.Policy.Protected[row.Entry]
		if row.Category != "CM-G06" || row.Status != delegatedAuthorityReview || row.FindingID != "" || guard == "" ||
			row.SDKVersion == "" || row.SDKInterfaceSHA == "" || len(row.Authorities) != 1 || len(row.Effects) == 0 {
			continue
		}
		authority := row.Authorities[0]
		if authority.Kind != delegatedOrganizationGuard || authority.IdentityMethod != "GetSenderOrgId" ||
			authority.IdentityScope != senderAttributeScope(authority.IdentityMethod) ||
			ValidateEvidence(s, authority.Identity) != nil || ValidateEvidence(s, authority.Authority) != nil ||
			ValidateEvidence(s, authority.Decision) != nil {
			continue
		}
		observation := authoritySourceObservation{
			Entry: row.Entry, PolicyGuard: guard, SDKVersion: row.SDKVersion, IdentityMethod: authority.IdentityMethod,
			IdentityScope: authority.IdentityScope, Identity: authorityLocation(authority.Identity),
			ComparedRole: authorityLocation(authority.Authority), DenyBeforeWrite: authorityLocation(authority.Decision),
		}
		for _, effect := range row.Effects {
			if ValidateEvidence(s, effect) == nil {
				observation.Writes = append(observation.Writes, authorityLocation(effect))
			}
		}
		if len(observation.Writes) != len(row.Effects) {
			continue
		}
		if role := authority.RoleRead; role != nil && ValidateEvidence(s, role.SDKRead) == nil && ValidateEvidence(s, role.RoleField) == nil {
			location := authorityLocation(role.SDKRead)
			observation.RoleRead, observation.RoleJSONField = &location, role.JSONField
		}
		context.Observations = append(context.Observations, observation)
	}
	return context
}

func (s *unifiedSession) withSourceAuthorityContext(stage, prompt string, input map[string]interface{}, limit int) (string, map[string]interface{}) {
	if s.q.DisableDiscoveryEvidenceBindingForEvaluation {
		return prompt, input
	}
	if stage != "discovery" {
		if stage != "candidate_review" && stage != "candidate_review_repair" {
			return prompt, input
		}
		candidates, _ := input["candidates"].([]map[string]interface{})
		permissionCandidate := false
		for _, candidate := range candidates {
			finding, ok := candidate["finding"].(Finding)
			permissionCandidate = permissionCandidate || ok && finding.Category == "CM-G06"
		}
		if !permissionCandidate {
			return prompt, input
		}
	}
	context := sourceAuthorityContext(s.source, s.r.Quality.SecurityPaths)
	if len(context.Observations) == 0 {
		return prompt, input
	}
	return s.withOptionalSourceContext(stage, prompt, input, limit, "host_authority_observations", context)
}

func (s *unifiedSession) withOptionalSourceContext(stage, prompt string, input map[string]interface{}, limit int, key string, context interface{}) (string, map[string]interface{}) {
	withContext := make(map[string]interface{}, len(input)+1)
	for name, value := range input {
		withContext[name] = value
	}
	withContext[key] = context
	withPrompt := prompt
	if stage == "discovery" {
		withPrompt, withContext = fitIndexedDiscoveryContext(s.source, withPrompt, withContext, !s.q.DisableDiscoveryEvidencePoolForEvaluation)
	}
	if packageContextFits(withPrompt, withContext, limit) {
		return withPrompt, withContext
	}
	return prompt, input
}
