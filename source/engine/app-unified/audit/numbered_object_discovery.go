package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

const numberedDiscoveryPolicy = "numbered-object-source-line/1"
const numberedDiscoveryOutput = ` Each physical source line begins with its line number and a tab. Return JSON containing findings. Each evidence object must contain only the supplied file path and start_line (the integer printed on the affected operation). Give one short Chinese clause each for reason, preconditions and suggestion. Cite the actual operation and account for surrounding guards and failure branches. Return an empty findings array when no new finding is supported.`

type numberedDiscoveryKey struct{}

func (s *unifiedSession) numberedObjectDiscovery(ctx context.Context, stage, prompt string, data interface{}, limit int) (context.Context, string, interface{}) {
	if stage != "discovery" || s.packageContext || s.q.Model.ProviderLabel != "ollama-local" ||
		s.q.DisableDiscoveryEvidenceBindingForEvaluation || ctx.Value(objectDiscoveryFormatKey{}) == nil ||
		!strings.Contains(prompt, verifiedLineDiscoveryOutput) {
		return ctx, prompt, data
	}
	input, _ := data.(map[string]interface{})
	files, _ := input["files"].([]map[string]string)
	if len(files) == 0 || input["source_lines"] != nil {
		return ctx, prompt, data
	}
	complete := make(map[string]string)
	for _, file := range s.source.Manifest.Files {
		if strings.HasSuffix(file.Path, ".go") {
			complete[file.Path] = string(file.Data)
		}
	}
	paths := make([]string, 0, len(files))
	for _, file := range files {
		path := file["path"]
		source, present := complete[path]
		if !present || source != file["source"] {
			return ctx, prompt, data
		}
		delete(complete, path)
		paths = append(paths, path)
	}
	if len(complete) != 0 {
		return ctx, prompt, data
	}
	numbered, _ := packageAnchorInput(input)
	rewritten := strings.Replace(prompt, verifiedLineDiscoveryOutput, numberedDiscoveryOutput, 1)
	rewritten = strings.NewReplacer(
		" Copy the full physical source line including leading tabs and spaces, without the line ending.", "",
		" Copy just one exact source line, including indentation, for each citation; describe surrounding control flow in your own short words.",
		" Describe surrounding control flow in your own short words.",
	).Replace(rewritten)
	if !packageContextFits(rewritten, numbered, limit) {
		return ctx, prompt, data
	}
	return context.WithValue(ctx, numberedDiscoveryKey{}, paths), rewritten, numbered
}

func numberedDiscoveryFormat(ctx context.Context) interface{} {
	paths, _ := ctx.Value(numberedDiscoveryKey{}).([]string)
	if len(paths) == 0 {
		return nil
	}
	categories, _ := ctx.Value(objectDiscoveryFormatKey{}).([]string)
	ids, _ := ctx.Value(objectRuleReferenceKey{}).([]string)
	return objectDiscoverySchema(categories, paths, ids...)
}

func numberedEvidenceProtocol(ctx context.Context) string {
	if ctx.Value(numberedDiscoveryKey{}) != nil {
		return numberedDiscoveryPolicy
	}
	return ""
}

func bindNumberedDiscoveryEvidence(s Snapshot, raw ModelFinding, index int) (ModelFinding, *DiscoveryEvidenceBinding) {
	requested := raw.Evidence
	if requested.StartLine < 1 || requested.EndLine != 0 || requested.Start != 0 || requested.End != 0 || requested.Quote != "" ||
		!strings.HasSuffix(requested.File, ".go") {
		return raw, nil
	}
	for _, file := range s.Manifest.Files {
		if file.Path != requested.File {
			continue
		}
		start := 0
		for line, physical := range bytes.SplitAfter(file.Data, []byte{'\n'}) {
			if line+1 != requested.StartLine {
				start += len(physical)
				continue
			}
			quote := string(bytes.TrimSuffix(physical, []byte{'\n'}))
			anchor := Evidence{file.Path, start, start + len(quote), line + 1, line + 1, quote}
			if strings.TrimSpace(quote) == "" || len(quote) > 12000 || ValidateEvidence(s, anchor) != nil || indexedCommentLine(s, anchor) {
				return raw, nil
			}
			bound := raw
			bound.Evidence = anchor
			valid, diagnostics := ValidateModel(s, ModelOutput{Findings: []ModelFinding{bound}})
			if len(valid) != 1 || len(diagnostics) != 0 {
				return raw, nil
			}
			return bound, &DiscoveryEvidenceBinding{Actor: "HOST_NUMBERED_SOURCE_LINE_BINDER", Policy: numberedDiscoveryPolicy,
				SourceDigest: s.Digest, FindingIndex: index, Original: raw, Bound: anchor}
		}
		break
	}
	return raw, nil
}

func (s *unifiedSession) bindNumberedDiscoveryOutput(out *ModelOutput) {
	calls := s.r.Quality.Calls
	if len(calls) == 0 || calls[len(calls)-1].EvidenceProtocol != numberedDiscoveryPolicy ||
		len(out.Findings) > 20 {
		return
	}
	for index, raw := range out.Findings {
		if bound, binding := bindNumberedDiscoveryEvidence(s.source, raw, index); binding != nil {
			out.Findings[index] = bound
			s.r.Quality.EvidenceBindings = append(s.r.Quality.EvidenceBindings, *binding)
		} else {
			// Only the numbered form is admissible for this request. Keep the
			// untouched model text in the saved raw response.
			out.Findings[index].Evidence = Evidence{File: raw.Evidence.File}
		}
	}
}

func validateNumberedDiscoveryBindings(s Snapshot, r Report) error {
	var expected, saved []DiscoveryEvidenceBinding
	for _, call := range r.Quality.Calls {
		if call.EvidenceProtocol != numberedDiscoveryPolicy {
			continue
		}
		if call.Stage != "discovery" || call.PackageDirectory != "" {
			return fmt.Errorf("NUMBERED_DISCOVERY_SCOPE_INVALID")
		}
		var out ModelOutput
		if call.Error != "" || json.Unmarshal([]byte(call.RawOutput), &out) != nil || len(out.Findings) > 20 {
			continue
		}
		for index, raw := range out.Findings {
			if _, row := bindNumberedDiscoveryEvidence(s, raw, index); row != nil {
				expected = append(expected, *row)
			}
		}
	}
	for _, binding := range r.Quality.EvidenceBindings {
		if binding.Policy == numberedDiscoveryPolicy {
			saved = append(saved, binding)
		}
	}
	if !reflect.DeepEqual(expected, saved) {
		return fmt.Errorf("NUMBERED_DISCOVERY_BINDING_INVALID")
	}
	return nil
}
