package audit

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

const EngineVersion = "0.5.0"
const SchemaVersion = "1.0"

var Categories = []string{"CM-G01", "CM-G02", "CM-G03", "CM-G04", "CM-G05", "CM-G06", "CM-G07"}

type File struct {
	Path   string `json:"path"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
	Data   []byte `json:"-"`
}
type Manifest struct {
	Version string `json:"version"`
	Files   []File `json:"files"`
}
type Snapshot struct {
	defaultReads []DefaultReader
	moduleContext *PackageModuleContext
	moduleSDK *SDKReference
	storeRolePaths               []SecurityPath
	localConstantUses            []LocalConstantBinding
	localDataUses []LocalDataBinding
	localLedgerScope *PackageLedgerScope
	localCallUses                []LocalCallBinding
	localAdapterUses             []PackageAdapterBinding
	localSDKInterface            *PackageSDKInterface
	legacySDKReferenceR03        bool
	helperContextsR06            bool
	helperContextIndexR06        *helperContextIndexR06
	functionContractsR05         bool
	replayHelpersR04             bool
	hostSourceRepair244          bool
	hostFieldSelector244         bool // private HOST branch, never a model input or JSON option
	rejectedMappingScope243      bool
	sourceRepairs242             bool
	effectiveConditions241       bool
	successConditions240         bool
	replayOrigin237              bool
	replayOriginContext237       *replayOriginContext237
	stringAdviceRequest236       *stringAdviceRequest236
	stringAdvice236              bool
	replayMethods235             bool
	runtimeLanguage234           bool
	sourceContracts233           bool
	numericGuardForms232         bool
	businessMarkerReplacement231 bool
	businessInputPreservation230 bool
	businessFieldRepair229       bool
	businessRepairNamespace228   bool
	businessQuality227           bool
	replayCoverage226            bool
	numericValueChange225        bool
	forwardingCriticism224       bool
	rejectedExampleScope223      bool
	sdkPaths222                  bool
	sdkPathIndex222              *sdkPathIndex222
	claimScope220                bool
	claimComposition219          bool
	semanticGuards218            bool
	sourceFixes217               bool
	closedFlows211               bool
	sourceDependencies216        bool
	runtimePolarity215           bool
	runtimeAssertions214         bool
	identityLiterals213          bool
	legacySDKRepairRouting213    bool
	legacyClosedBindings212      bool
	closedFlowAnalysis211        *ClosedFlowAnalysis211
	fieldSemantics208            bool
	outcomeScopes207             bool
	adviceProof206               bool
	rangeTools206                *rangeToolIndex206 // immutable source-bound tools, request-local only
	contentPolarity205           bool               // occurrence-local checks; old direct fixtures keep their policy
	claimSemantics204            bool
	claimEvidence203             bool // request-local opt-in; historical direct fixtures keep their original policy
	legacyIdentityPredicates202  bool
	legacyIdentityReferences201  bool
	legacyIdentityAdvice200      bool
	legacySemanticBounds         bool
	legacyScopedText             bool
	stringSequencesEnabled       bool
	legacySequenceProtocol       bool
	legacyAttributedCorrection   bool
	legacySourceFocusedBasis     bool
	legacyAdviceNegation         bool
	legacyResponseSequences      bool
	legacyResponsePayloads       bool
	legacyReturnContracts        bool
	legacyReturnAdvice188        bool
	legacyExplanation189         bool
	legacyReturnTopic190         bool
	legacyResponseComposition191 bool
	legacyResponsePredicate192   bool
	legacyGatePrecision193       bool
	legacySDKPreconditions195    bool
	sdkSuccessPaths194           *SDKSuccessPathAnalysis194 // request-local immutable conditional source facts
	nativeStages196              *NativeStageAnalysis196    // request-local immutable arithmetic stages
	legacyReviewBounds           bool
	reviewBounds                 *reviewBoundIndex
	legacyLanguageValidation     bool
	legacyDomainReview           bool
	legacyHostValidation         bool
	decisionProofs               *decisionProofIndex
	Manifest                     Manifest     `json:"manifest"`
	Digest                       string       `json:"digest"`
	Policy                       Policy       `json:"policy"`
	qualityFacts                 *SourceFacts // request-local immutable analysis, never a global cache
	checkedSDKWrites             *[]discoveryWriteCheck
	discoveryVariableScope       *sourceVariableScope
	discoveryFixedRanges         []discoveryFixedRange
}
type Range struct {
	Min int64 `json:"min"`
	Max int64 `json:"max"`
}
type Policy struct {
	Protected map[string]string            `json:"protected_methods"`
	Numeric   map[string]Range             `json:"numeric_ranges"`
	Callers   map[string]CallerRequirement `json:"caller_requirements,omitempty"`
	Replays   map[string]ReplayRequirement `json:"replay_protection,omitempty"`
}
type Evidence struct {
	File      string `json:"file"`
	Start     int    `json:"start_byte"`
	End       int    `json:"end_byte"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	Quote     string `json:"quote"`
}
type Finding struct {
	SourceRepair *SourceRepair `json:"source_repair,omitempty"`
	ID               string            `json:"finding_id"`
	Category         string            `json:"category"`
	Title            string            `json:"title"`
	Severity         string            `json:"severity"`
	Origin           string            `json:"origin"`
	Kind             string            `json:"evidence_kind"`
	Function         string            `json:"function"`
	Evidence         Evidence          `json:"evidence"`
	Fact             string            `json:"observed_fact"`
	Reason           string            `json:"reason"`
	Preconditions    string            `json:"preconditions"`
	Suggestion       string            `json:"suggestion"`
	Review           string            `json:"review_state"`
	Verification     string            `json:"fix_verification"`
	ModelExplanation *ModelFinding     `json:"model_explanation,omitempty"`
	ExplanationCheck *ExplanationCheck `json:"model_explanation_validation,omitempty"`
}

// These statuses are assigned by the service, never accepted from model output.
// They describe source matching, not semantic correctness or a tested fix.
type ExplanationCheck struct {
	Evidence  string `json:"evidence_status"`
	Semantics string `json:"semantic_status"`
	Fix       string `json:"fix_status"`
}
type RuleCoverage struct {
	Category string `json:"category"`
	Status   string `json:"status"`
	Note     string `json:"note"`
}
type Diagnostic struct {
	Stage   string `json:"stage"`
	Code    string `json:"code"`
	Message string `json:"message"`
}
type Usage struct {
	ContextBudget *LocalContextBudget `json:"local_context_budget,omitempty"`
	Transport209    *ModelTransport209 `json:"model_transport,omitempty"`
	Provider        string             `json:"provider"`
	Model           string             `json:"model"`
	InputTokens     int                `json:"input_tokens"`
	OutputTokens    int                `json:"output_tokens"`
	Requests        int                `json:"requests"`
	LatencyMS       int64              `json:"latency_ms"`
	CostEstimate    float64            `json:"cost_estimate_cny"`
	CostKnown       bool               `json:"cost_known"`
	PriceSource     string             `json:"price_source"`
	CostEstimateUSD float64            `json:"cost_estimate_usd,omitempty"`
	CostKnownUSD    bool               `json:"cost_known_usd,omitempty"`
}
type Alert struct {
	ID        string `json:"alert_id"`
	FindingID string `json:"finding_id"`
	Priority  string `json:"priority"`
	Status    string `json:"status"`
}
type Review struct {
	FindingID string `json:"finding_id"`
	Decision  string `json:"decision"`
	Reason    string `json:"reason"`
	At        string `json:"at"`
}
type Report struct {
	ID                 string              `json:"report_id"`
	Schema             string              `json:"schema_version"`
	Revision           int                 `json:"report_revision"`
	Parent             string              `json:"parent_report_id,omitempty"`
	Supersedes         string              `json:"supersedes_report_id,omitempty"`
	Project            string              `json:"project_name"`
	BusinessVersion    string              `json:"business_version"`
	GeneratedAt        string              `json:"generated_at"`
	Engine             string              `json:"engine_version"`
	EngineDigest       string              `json:"engine_source_digest"`
	DeliveryBuild      string              `json:"delivery_build,omitempty"`
	RulesetID          string              `json:"ruleset_id"`
	RulesetVersion     string              `json:"ruleset_version"`
	RuleDigest         string              `json:"rule_digest"`
	PromptDigest       string              `json:"prompt_digest"`
	SourceDigest       string              `json:"source_digest"`
	Manifest           Manifest            `json:"source_manifest"`
	Mode               string              `json:"mode"`
	AIStatus           string              `json:"ai_status"`
	AnalysisStatus     string              `json:"analysis_status"`
	Gate               string              `json:"gate"`
	Coverage           []RuleCoverage      `json:"coverage"`
	Findings           []Finding           `json:"findings"`
	Alerts             []Alert             `json:"alerts"`
	Diagnostics        []Diagnostic        `json:"diagnostics"`
	Reviews            []Review            `json:"review_snapshot"`
	Usage              Usage               `json:"model_usage"`
	Timings            map[string]int64    `json:"stage_ms"`
	Quality            *QualityReport      `json:"quality,omitempty"`
	ContentCorrections []ContentCorrection `json:"content_corrections,omitempty"`
}

func Hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func JSON(v interface{}) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}
func Now() string { return time.Now().UTC().Format(time.RFC3339Nano) }
func ValidID(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 16 && len(s) == 32
}
func DigestOK(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && len(s) == 64
}
func FindingID(f Finding) string {
	return Hash([]byte(fmt.Sprintf("%s:%s:%d:%d", f.Category, f.Evidence.File, f.Evidence.Start, f.Evidence.End)))[:24]
}
