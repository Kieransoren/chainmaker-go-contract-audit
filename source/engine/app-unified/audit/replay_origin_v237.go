package audit

import (
	"context"
	"go/parser"
	"go/token"
	"regexp"
	"strings"
)

const replayOriginPolicy237 = "source-policy-comment-origin/1.0"
const replayOriginCode237 = "BUSINESS_NONEMPTY_MARKER_DECLARATION_ATTRIBUTION_UNPROVED"
const replayOriginScope237 = "Explicit audit-policy replay configuration and checker semantics are distinct from source comments. Comment evidence is inert documentation, not external business authority. A lexical mention is not semantic approval; absence of this bounded clause cannot prove every paraphrase absent. No execution, external reachability, chain persistence/rollback, full-advice or patch approval."
const replayOriginRepairContract237 = ` REQUIREMENT ORIGIN: distinguish requirement_origin237.explicit_policy from the bound source comments and implementation-derived conditions. Do not call a nonempty marker an explicit source declaration when the comments only declare at-most-once behavior. State which premise comes from the explicit replay checker policy and which is inferred from the existing seen-nonempty implementation. A comment mention is not independently approved business policy. Rewrite each failed field entirely, preserve correct source facts, admitted inputs and checked SDK errors; do not simply append an attribution disclaimer to the rejected sentence. No new repair call or code execution is authorized.`

type ReplayOrigin237 struct {
	Policy          string     `json:"policy"`
	SourceDigest    string     `json:"source_digest"`
	CheckID         string     `json:"check_id"`
	PolicyFile      Evidence   `json:"explicit_policy"`
	PolicyPointer   string     `json:"policy_json_pointer"`
	PolicySemantics string     `json:"nonempty_requirement_origin"`
	Function        Evidence   `json:"bound_function"`
	SourceComments  []Evidence `json:"bound_source_comments"`
	CommentStatus   string     `json:"source_comment_marker_clause_status"`
	Scope           string     `json:"scope"`
}

type replayOriginContext237 struct {
	request       context.Context
	Digest        string
	PolicyDigest  string
	PolicyFile    Evidence
	Comments      []Evidence
	CommentStatus string
	Seal          string
}

// Compiled once, then shared readonly. Each request keeps its own bound context.
var commentMarker237 = regexp.MustCompile(`(?i)(?:non[- ]?empty[ \t]+(?:durable[ \t]+)?marker|非空(?:持久)?标记)`)
var sourceMarkerClaim237 = regexp.MustCompile(`(?i)(?:源码(?:注释)?|源代码(?:注释)?|source[ \t]+(?:code|comments?))[ \t]*(?:(?:明确|已经|已|explicitly)[ \t]*)?(?:声明|约定|要求|declares?|requires?|specifies?)[^。；;\n]{0,180}(?:非空(?:持久)?标记|non[- ]?empty[ \t]+(?:durable[ \t]+)?marker)`)
var originClaimBan237 = regexp.MustCompile(`(?i)(?:(?:不要|不应|不得|禁止|避免)(?:再)?(?:说|声称|断言|认为)[ \t]*|(?:do[ \t]+not|don't|must[ \t]+not|should[ \t]+not|never)[ \t]+(?:claim|say|assert)[ \t]+(?:that[ \t]+)?)$`)

func originContextSeal237(x *replayOriginContext237) string {
	if x == nil {
		return ""
	}
	value := *x
	value.Seal = ""
	return Hash(JSON(value))
}

func buildReplayOriginContext237(ctx context.Context, s Snapshot) *replayOriginContext237 {
	if !s.replayOrigin237 || len(s.Policy.Replays) == 0 || ctx.Err() != nil || !sourceFixPins217(s) || Hash(JSON(s.Manifest)) != s.Digest {
		return nil
	}
	x := &replayOriginContext237{request: ctx, Digest: s.Digest, PolicyDigest: Hash(JSON(s.Policy.Replays)), Comments: []Evidence{}, CommentStatus: "NO_BOUNDED_NONEMPTY_MARKER_CLAUSE_IN_SOURCE_COMMENTS"}
	total := 0
	for _, file := range s.Manifest.Files {
		if ctx.Err() != nil {
			return nil
		}
		if file.Path == "audit-policy.json" {
			x.PolicyFile = Evidence{file.Path, 0, len(file.Data), 1, 1 + strings.Count(string(file.Data), "\n"), string(file.Data)}
		}
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, file.Path, file.Data, parser.ParseComments)
		if err != nil {
			return nil
		}
		unit := &factUnit{file, tree, fs, factImports(tree)}
		for _, group := range tree.Comments {
			for _, comment := range group.List {
				ev := unit.evidence(comment)
				total += len(ev.Quote)
				if total > 8192 || len(x.Comments) >= 64 || ValidateEvidence(s, ev) != nil {
					return nil
				}
				x.Comments = append(x.Comments, ev)
				if commentMarker237.MatchString(ev.Quote) {
					x.CommentStatus = "LEXICAL_MENTION_PRESENT_REQUIRES_CONTENT_REVIEW"
				}
			}
		}
	}
	if x.PolicyFile.File == "" || ValidateEvidence(s, x.PolicyFile) != nil || ctx.Err() != nil {
		return nil
	}
	x.Seal = originContextSeal237(x)
	return x
}

func replayOrigin237(s Snapshot, c BusinessCheck) *ReplayOrigin237 {
	x := s.replayOriginContext237
	if !s.replayOrigin237 || x == nil || x.request == nil || x.request.Err() != nil || x.Digest != s.Digest || x.PolicyDigest != Hash(JSON(s.Policy.Replays)) || x.Seal != originContextSeal237(x) ||
		!sourceFixPins217(s) || Hash(JSON(s.Manifest)) != s.Digest ||
		c.SourceStatus == "UNSUPPORTED_FLOW" || c.Evidence == nil || s.Policy.Replays[c.Function] != c.Requirement || ValidateEvidence(s, *c.Evidence) != nil {
		return nil
	}
	return &ReplayOrigin237{replayOriginPolicy237, s.Digest, c.ID, x.PolicyFile, "/replay_protection/" + c.Function,
		"EXPLICIT_REPLAY_POLICY_CHECKER_SEMANTICS_NOT_SOURCE_COMMENT", *c.Evidence, append([]Evidence{}, x.Comments...), x.CommentStatus, replayOriginScope237}
}

func replayOriginQuality237(s Snapshot, c BusinessCheck, d BusinessDecision) ([]BusinessQualityWitness227, []string) {
	if !s.replayOrigin237 || d.Disposition == "unresolved" || !emptyMarkerCause222(c) {
		return nil, nil
	}
	origin := replayOrigin237(s, c)
	if origin == nil || string(JSON(origin)) != string(JSON(c.Origin237)) {
		return nil, []string{"BUSINESS_REPLAY_ORIGIN_UNAVAILABLE"}
	}
	if origin.CommentStatus != "NO_BOUNDED_NONEMPTY_MARKER_CLAUSE_IN_SOURCE_COMMENTS" {
		return nil, nil
	}
	witnesses, checks := []BusinessQualityWitness227{}, []string{}
	for _, field := range []struct{ name, text string }{{"basis", d.Basis}, {"preconditions", d.Preconditions}, {"suggestion", d.Suggestion}} {
		for _, loc := range sourceMarkerClaim237.FindAllStringIndex(field.text, -1) {
			prefix := afterBoundary215(field.text[:loc[0]], "。；;\n，,")
			if ban := originClaimBan237.FindStringIndex(prefix); ban != nil && !criticismNegated215(prefix[:ban[0]]) {
				continue
			}
			if !assertedBusinessSpan227(field.text, loc[0], loc[1]) || businessOutcomeDenied227(prefix) || inputNegatedEnglish230.MatchString(prefix) {
				continue
			}
			ev := append([]Evidence{origin.Function, origin.PolicyFile}, origin.SourceComments...)
			witnesses = append(witnesses, BusinessQualityWitness227{Policy: replayOriginPolicy237, SourceDigest: s.Digest, CheckID: c.ID, Field: field.name, TextDigest: Hash([]byte(field.text)), Start: loc[0], End: loc[1], Quote: field.text[loc[0]:loc[1]], Code: replayOriginCode237, Evidence: ev, Scope: replayOriginScope237})
			checks = append(checks, replayOriginCode237+":"+field.name)
		}
	}
	return witnesses, checks
}

func replayOriginRepairPrompt237(s Snapshot, plan *BusinessFieldRepairPlan229, prompt string) string {
	if !s.replayOrigin237 || plan == nil {
		return prompt
	}
	for _, item := range plan.Items {
		for _, target := range item.Targets {
			for _, w := range target.RejectedAssertions {
				if w.Code == replayOriginCode237 {
					return prompt + replayOriginRepairContract237
				}
			}
		}
	}
	return prompt
}
