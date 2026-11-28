package audit

import (
	"bytes"
	"strings"
)

// DiscoveryEvidenceBinding records a host operation, never a model endorsement.
// The quote must equal exactly one complete physical line in its named Go file.
// CRLF delimiters may be excluded; a CR included by legacy source_lines remains
// valid. No other trimming, fuzzy match, filename search or prose repair is allowed.
type DiscoveryEvidenceBinding struct {
	Actor        string       `json:"actor"`
	Policy       string       `json:"policy"`
	SourceDigest string       `json:"source_digest"`
	FindingIndex int          `json:"finding_index"`
	Original     ModelFinding `json:"original_model_finding"`
	Bound        Evidence     `json:"bound_evidence"`
}

func bindDiscoveryEvidence(s Snapshot, raw ModelFinding, index int) (ModelFinding, *DiscoveryEvidenceBinding) {
	if ValidateEvidence(s, raw.Evidence) == nil || raw.Evidence.Quote == "" || len(raw.Evidence.Quote) > 12000 {
		return raw, nil
	}
	var bound Evidence
	matches := 0
	for _, file := range s.Manifest.Files {
		if file.Path != raw.Evidence.File || !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		offset := 0
		for line, data := range bytes.SplitAfter(file.Data, []byte{'\n'}) {
			quote := bytes.TrimSuffix(data, []byte{'\n'})
			if bytes.HasSuffix(data, []byte{'\r', '\n'}) && string(quote[:len(quote)-1]) == raw.Evidence.Quote {
				quote = quote[:len(quote)-1]
			}
			if len(bytes.TrimSpace(quote)) > 0 && string(quote) == raw.Evidence.Quote {
				matches++
				bound = Evidence{file.Path, offset, offset + len(quote), line + 1, line + 1, string(quote)}
			}
			offset += len(data)
		}
	}
	if matches != 1 || ValidateEvidence(s, bound) != nil {
		return raw, nil
	}
	canonical := raw
	canonical.Evidence = bound
	valid, diagnostics := ValidateModel(s, ModelOutput{Findings: []ModelFinding{canonical}})
	if len(valid) != 1 || len(diagnostics) != 0 {
		return raw, nil
	}
	return canonical, &DiscoveryEvidenceBinding{
		Actor:        "HOST_EXACT_SOURCE_LINE_BINDER",
		Policy:       "unique-complete-physical-line-in-declared-go-file-v1",
		SourceDigest: s.Digest, FindingIndex: index, Original: raw, Bound: bound,
	}
}
