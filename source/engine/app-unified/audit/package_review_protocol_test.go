package audit

import (
	"context"
	"strings"
	"testing"
)

func TestR83PackageReviewFormatPreservesTypedObligations(t *testing.T) {
	q := &QualityReport{}
	s := &unifiedSession{r: Report{Quality: q}, packageContext: true,
		q: Request{Model: ModelConfig{ProviderLabel: "ollama-local", PackageAnchors: true}}}
	input := map[string]interface{}{"files": []map[string]string{}, "source_facts": &SourceFacts{},
		"local_call_bindings": []LocalCallBinding{}, "local_context_coverage": map[string]int{},
		"candidates": []map[string]interface{}{{"candidate_id": "candidate-0002", "finding": Finding{Category: "CM-G05"},
			"required_claim_facts": []map[string]string{}, "required_transfer_facts": []map[string]string{}}}}
	ctx, prompt := s.packageReviewProtocol(context.Background(), "candidate_review", "review", input, &ReviewOutput{}, 48000)
	if format := string(JSON(pathResponseFormat(ctx))); !strings.Contains(format, "chainmaker_path_review") ||
		!strings.Contains(format, "candidate-0002") || !strings.Contains(prompt, "only inside patch") {
		t.Fatal("plain package review did not use the strict contract")
	}
	ctx, prompt = s.packageReviewProtocol(context.Background(), "candidate_review", "review", input, &ReviewOutput{}, 1)
	if prompt != "review" || !strings.Contains(string(JSON(pathResponseFormat(ctx))), "chainmaker_path_review") {
		t.Fatal("the grammar must not displace input to fit the optional instructions")
	}
	row := input["candidates"].([]map[string]interface{})[0]
	row["required_claim_facts"] = []map[string]string{{"fact_id": "fact-1"}}
	ctx, _ = s.packageReviewProtocol(context.Background(), "candidate_review", "review", input, &ReviewOutput{}, 48000)
	if strings.Contains(string(JSON(pathResponseFormat(ctx))), "chainmaker_path_review") {
		t.Fatal("typed claims must retain the richer review format")
	}
	row["required_claim_facts"] = []map[string]string{}
	input["business_checks"] = []string{"approval"}
	if len(packagePlainReviewIDs(input, q)) != 0 {
		t.Fatal("business obligations lost their original protocol")
	}
}
