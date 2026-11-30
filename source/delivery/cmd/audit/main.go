package main

import (
	"byns/audit/audit"
	"byns/audit/chainbridge"
	"byns/audit/evaluation"
	"byns/delivery/disclosure"
	"byns/delivery/presentation"
	"byns/delivery/review"
	"byns/delivery/verification"
	"byns/delivery/web"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func root() (string, error) {
	if p := os.Getenv("AUDIT_PROJECT_ROOT"); p != "" {
		if _, e := os.Stat(filepath.Join(p, ".audit-project")); e != nil {
			return "", fmt.Errorf("AUDIT_PROJECT_ROOT missing marker")
		}
		return filepath.Abs(p)
	}
	wd, _ := os.Getwd()
	exe, _ := os.Executable()
	for _, start := range []string{wd, filepath.Dir(exe)} {
		for p := start; ; p = filepath.Dir(p) {
			if _, e := os.Stat(filepath.Join(p, ".audit-project")); e == nil {
				return p, nil
			}
			if filepath.Dir(p) == p {
				break
			}
		}
	}
	return "", fmt.Errorf("project root not found; set AUDIT_PROJECT_ROOT (no files created)")
}
func main() { os.Exit(run()) }
func run() int {
	project, e := root()
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 4
	}
	if len(os.Args) < 2 {
		help()
		return 0
	}
	store := audit.Store{Root: filepath.Join(project, "outputs", "runs")}
	ctx := context.Background()
	command := os.Args[1]
	args := os.Args[2:]
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fail := func(err error) int { fmt.Fprintln(os.Stderr, err); return 4 }
	emit := func(v interface{}) { json.NewEncoder(os.Stdout).Encode(v) }
	switch command {
	case "version":
		emit(map[string]string{"runtime_variant": presentation.RuntimeVariant, "view_schema": presentation.ViewSchema, "pipeline_version": audit.UnifiedVersion, "delivery_build": audit.DeliveryBuild, "engine_source_digest": audit.EngineDigest(), "core_rule_engine_version": audit.EngineVersion, "disclosure_candidate": "disclosure-governance-r01"})
		return 0
	case "scan":
		p := fs.String("path", "", "source directory or .go file")
		checkpoint := fs.String("checkpoint-id", "", "32-character checkpoint ID; create by default")
		resume := fs.Bool("resume-checkpoint", false, "resume the same source/configuration; unresolved effects block")
		name := fs.String("project", "BYNS audit", "project label")
		version := fs.String("version", "v1", "source business version")
		parent := fs.String("parent", "", "parent report ID")
		mode := fs.String("mode", "audit", "audit (full analysis + evidence + review)|rule|assist (legacy)")
		ai := fs.String("ai", "auto", "auto (configured DeepSeek, otherwise rules only)|off|mock|local|deepseek")
		if fs.Parse(args) != nil {
			return 4
		}
		selected := *ai
		if selected == "auto" {
			selected = "off"
			if os.Getenv("AUDIT_DEEPSEEK_KEY") != "" {
				selected = "deepseek"
			}
		}
		c := modelConfig(selected)
		r, e := audit.Run(ctx, store, audit.Request{Path: *p, Project: *name, Version: *version, Parent: *parent, Mode: *mode, Model: c, CheckpointID: *checkpoint, ResumeCheckpoint: *resume})
		if e != nil {
			if strings.Contains(e.Error(), "policy duplicate or invalid JSON:") {
				return fail(fmt.Errorf("audit-policy.json contains invalid JSON or duplicate keys"))
			}
			return fail(e)
		}
		viewStart := time.Now()
		view, viewErr := presentation.Ensure(store, r.ID)
		result := map[string]interface{}{"report_id": r.ID, "findings": len(r.Findings), "alerts": len(r.Alerts), "gate": r.Gate, "ai_status": r.AIStatus, "report": filepath.Join(store.Root, r.ID, "report.json"), "view_ms": time.Since(viewStart).Milliseconds()}
		if *checkpoint != "" {
			result["checkpoint_id"] = *checkpoint
		}
		if viewErr != nil {
			result["view_error"] = "REPORT_SAVED_READING_VIEW_UNAVAILABLE"
		} else {
			result["reading_view"] = view.Path
			result["view_manifest"] = view.ManifestPath
		}
		emit(result)
		if viewErr != nil {
			return 3
		}
		if r.AnalysisStatus == "PARTIAL" || r.AnalysisStatus == "AI_INCOMPLETE" {
			return 3
		}
		if len(r.Findings) > 0 {
			return 2
		}
		if r.Gate == "REVIEW_REQUIRED" {
			return 3
		}
		return 0
	case "list":
		r, e := store.List()
		if e != nil {
			return fail(e)
		}
		emit(r)
		return 0
	case "report":
		id := fs.String("id", "", "report ID")
		format := fs.String("format", "json", "json|markdown")
		if fs.Parse(args) != nil {
			return 4
		}
		_, b, e := store.Load(*id)
		if e != nil {
			return fail(e)
		}
		if *format == "markdown" {
			view, err := presentation.Ensure(store, *id)
			if err != nil {
				return fail(fmt.Errorf("REPORT_SAVED_READING_VIEW_UNAVAILABLE"))
			}
			fmt.Print(string(view.Markdown))
		} else {
			os.Stdout.Write(b)
		}
		return 0
	case "review":
		id := fs.String("id", "", "report ID")
		f := fs.String("finding", "", "finding ID")
		decision := fs.String("decision", "", "CONFIRMED|DISMISSED")
		reason := fs.String("reason", "", "review reason")
		if fs.Parse(args) != nil {
			return 4
		}
		r, e := store.Review(*id, *f, *decision, *reason)
		if e != nil {
			return fail(e)
		}
		view, viewErr := presentation.Ensure(store, r.ID)
		result := map[string]string{"report_id": r.ID, "supersedes": r.Supersedes}
		if viewErr != nil {
			result["view_error"] = "REPORT_SAVED_READING_VIEW_UNAVAILABLE"
		} else {
			result["reading_view"] = view.Path
			result["view_manifest"] = view.ManifestPath
		}
		emit(result)
		if viewErr != nil {
			return 3
		}
		return 0
	case "correct-content":
		id := fs.String("id", "", "immutable parent report ID")
		file := fs.String("file", "", "local CorrectionRequest JSON (explicit actor, source_digest, target, field, text, basis)")
		if fs.Parse(args) != nil || fs.NArg() != 0 {
			return 4
		}
		q, err := readCorrection(*file)
		if err != nil {
			return fail(err)
		}
		r, err := store.CorrectContent(*id, q)
		if err != nil {
			return fail(err)
		}
		view, viewErr := presentation.Ensure(store, r.ID)
		result := map[string]string{"report_id": r.ID, "supersedes": r.Supersedes, "actor": q.Actor, "operation": "LOCAL_EDITORIAL_REVISION"}
		if viewErr != nil {
			result["view_error"] = "REPORT_SAVED_READING_VIEW_UNAVAILABLE"
		} else {
			result["reading_view"], result["view_manifest"] = view.Path, view.ManifestPath
		}
		emit(result)
		if viewErr != nil {
			return 3
		}
		return 0
	case "content-review", "content-review-template":
		id := fs.String("id", "", "immutable report ID")
		file := fs.String("file", "", "attributed full-field review JSON; absent reads current review state")
		actor := fs.String("actor", "", "template actor: LOCAL_OPERATOR|DEVELOPMENT_ASSISTANT")
		if fs.Parse(args) != nil || fs.NArg() != 0 {
			return 4
		}
		if command == "content-review-template" {
			q, err := review.Template(store, *id, *actor)
			if err != nil {
				return fail(err)
			}
			emit(q)
			return 0
		}
		if *file == "" {
			state, err := review.Inspect(store, *id)
			if err != nil {
				return fail(err)
			}
			emit(state)
			return 0
		}
		q, err := review.FileRequest(*file)
		if err != nil {
			return fail(err)
		}
		state, err := review.Write(store, *id, q)
		if err != nil {
			return fail(err)
		}
		view, viewErr := presentation.Ensure(store, *id)
		result := map[string]interface{}{"report_id": *id, "content_review": state, "raw_report_unchanged": true}
		if viewErr != nil {
			result["view_error"] = "REVIEW_SAVED_READING_VIEW_UNAVAILABLE"
		} else {
			result["reading_view"] = view.Path
			result["view_manifest"] = view.ManifestPath
		}
		emit(result)
		if viewErr != nil {
			return 3
		}
		return 0
	case "anchor":
		id := fs.String("id", "", "report ID")
		mock := fs.Bool("mock", false, "explicit offline mock ledger, NOT a chain")
		if fs.Parse(args) != nil {
			return 4
		}
		if !*mock {
			return fail(fmt.Errorf("real chain disabled in main CLI; use separately configured chain-sdk bridge after authorization"))
		}
		receipt, e := audit.Submit(ctx, store, *id, audit.MockLedger{Path: filepath.Join(project, "outputs", "mockchain", "ledger.json")})
		if e != nil {
			return fail(e)
		}
		emit(receipt)
		if receipt.Status != "MOCK_CONFIRMED" {
			return 4
		}
		return 0
	case "verify":
		p := fs.String("report", "", "original JSON file")
		id := fs.String("id", "", "expected report ID")
		mock := fs.Bool("mock", false, "offline mock ledger")
		source := fs.String("source", "", "optional source path to recompute using snapshot rules")
		currentRules := fs.Bool("verify-current-rules", false, "compare report to current local rules and engine")
		bridgeBinary := fs.String("chain-bridge", "", "trusted SDK bridge executable")
		chainConfig := fs.String("chain-config", "", "trusted SDK configuration")
		chainContract := fs.String("chain-contract", "", "dedicated registry contract")
		chainID := fs.String("chain-id", "", "expected chain identity")
		if fs.Parse(args) != nil {
			return 4
		}
		realRequested := *bridgeBinary != "" || *chainConfig != "" || *chainContract != "" || *chainID != ""
		if *mock == realRequested {
			return fail(fmt.Errorf("choose exactly one explicit backend: --mock or trusted chain configuration"))
		}
		raw, err := os.ReadFile(*p)
		if err != nil {
			return fail(err)
		}
		options := verification.Options{CurrentRules: *currentRules}
		if *source != "" {
			snapshot, err := audit.SnapshotDir(*source)
			if err != nil {
				return fail(err)
			}
			options.SourceDigest = snapshot.Digest
		}
		if *mock {
			result := verification.Apply(audit.Verify(ctx, raw, *id, audit.MockLedger{Path: filepath.Join(project, "outputs", "mockchain", "ledger.json")}), raw, options)
			emit(result)
			if result.Status == "MOCK_MATCH" {
				return 0
			}
			return 5
		}
		ledger, err := chainbridge.New(*bridgeBinary, *chainConfig, *chainContract)
		if err != nil {
			return fail(err)
		}
		expected, err := expectedChainID(*chainConfig, *chainID)
		if err != nil {
			return fail(err)
		}
		result, err := web.VerifyBoundReport(ctx, ledger, expected, *chainContract, raw, *id, options)
		if err != nil {
			return fail(err)
		}
		emit(result)
		if result.Status == "MATCH" {
			return 0
		}
		return 5
	case "rules":
		emit(map[string]interface{}{"id": "chainmaker-go", "version": audit.RuleVersion, "rule_digest": audit.RuleDigest(), "engine_version": audit.EngineVersion, "categories": audit.Categories})
		return 0
	case "eval":
		manifest := fs.String("manifest", filepath.Join(project, "datasets", "labels.json"), "dataset labels manifest, never sent to model")
		mode := fs.String("mode", "rule", "rule|llm|hybrid")
		split := fs.String("split", "test", "dev|val|test|all")
		ai := fs.String("ai", "off", "live is required for model baselines")
		if fs.Parse(args) != nil {
			return 4
		}
		summary, e := evaluation.Run(ctx, *manifest, filepath.Join(project, "outputs", "evaluations"), *mode, *split, modelConfig(*ai))
		if e != nil {
			return fail(e)
		}
		emit(map[string]interface{}{"evaluation_id": summary.ID, "samples": summary.Samples, "completed": summary.Completed, "metrics": summary.Metrics, "summary": filepath.Join(project, "outputs", "evaluations", "eval-"+summary.ID, "summary.json")})
		return 0
	case "disclosure-plan":
		id := fs.String("id", "", "locally reviewed report ID")
		finding := fs.String("finding-digest", "", "SHA-256 commitment to review evidence")
		if fs.Parse(args) != nil {
			return 4
		}
		request, err := disclosure.Registration(store, *id, *finding)
		if err != nil {
			return fail(err)
		}
		emit(request)
		return 0
	case "serve":
		addr := fs.String("listen", "127.0.0.1:8787", "loopback address")
		localModel := fs.String("local-model", "", "enable one project-supported local Ollama model")
		deepseek := fs.Bool("deepseek", false, "enable explicitly selected official DeepSeek using host environment credential")
		bridgeBinary := fs.String("chain-bridge", "", "trusted SDK bridge executable (absolute path)")
		chainConfig := fs.String("chain-config", "", "trusted publisher SDK configuration (absolute path)")
		chainContract := fs.String("chain-contract", "", "dedicated audit_ registry contract")
		chainID := fs.String("chain-id", "", "expected chain identity; defaults to the trusted SDK configuration")
		ggufRuntime := fs.String("gguf-runtime", "", "trusted executable for the workbench GGUF selector")
		ggufDir := fs.String("gguf-dir", "", "default directory for the workbench GGUF selector")
		examplesDir := fs.String("examples-dir", "", "directory of selectable local contract projects")
		disclosureLocal := fs.Bool("disclosure-local", false, "save candidate disclosure events in the local workbench")
		disclosureDemo := fs.Bool("disclosure-demo", false, "show the synthetic offline disclosure timeline")
		disclosureChain := fs.Bool("disclosure-chain", false, "show a disclosure timeline from the configured SDK bridge")
		signLocally := fs.Bool("local-disclosure-signing", false, "enable signing with this generated local demo chain’s SDK accounts")
		chainCheckedAt := fs.String("local-chain-startup-checked-at", "", "startup timestamp from successful local deployment readback")
		if fs.Parse(args) != nil {
			return 4
		}
		s := web.New(store, filepath.Join(project, "work", "uploads"))
		s.ExamplesDir = *examplesDir
		s.EnableProjectFilePicker()
		if *ggufDir != "" {
			s.EnableManagedModels(*ggufRuntime, *ggufDir)
		}
		if *deepseek {
			if err := s.EnableDeepSeek(os.Getenv("AUDIT_DEEPSEEK_KEY")); err != nil {
				return fail(err)
			}
		}
		if *bridgeBinary != "" || *chainConfig != "" || *chainContract != "" || *chainID != "" {
			ledger, err := chainbridge.New(*bridgeBinary, *chainConfig, *chainContract)
			if err != nil {
				return fail(err)
			}
			expected, err := expectedChainID(*chainConfig, *chainID)
			if err != nil {
				return fail(err)
			}
			s.RealLedger, s.ChainID, s.ChainContract = ledger, expected, *chainContract
			if *disclosureChain {
				s.Disclosures, s.DisclosureChainID, s.DisclosureContract = ledger, expected, *chainContract
			}
		}
		if *disclosureChain && s.Disclosures == nil {
			return fail(fmt.Errorf("DISCLOSURE_BACKEND_CONFIGURATION_INVALID"))
		}
		if *signLocally {
			if !*disclosureChain || filepath.Base(*chainConfig) != "sdk-reporter.yml" {
				return fail(fmt.Errorf("LOCAL_DISCLOSURE_SIGNER_CONFIGURATION_INVALID"))
			}
			dir := filepath.Dir(*chainConfig)
			info, err := os.Stat(dir)
			if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
				return fail(fmt.Errorf("LOCAL_DISCLOSURE_SIGNERS_REQUIRE_PRIVATE_STATE"))
			}
			if _, err := os.Stat(filepath.Join(dir, "demo.json")); err != nil {
				return fail(fmt.Errorf("LOCAL_DISCLOSURE_DEMO_REQUIRED"))
			}
			s.OnlineSigners = make(map[string]*chainbridge.Bridge)
			for role, file := range map[string]string{
				disclosure.LocalReporter: "sdk-reporter.yml", disclosure.LocalMaintainer: "sdk-maintainer.yml", disclosure.LocalAdmin: "sdk-admin.yml",
			} {
				signer, err := chainbridge.New(*bridgeBinary, filepath.Join(dir, file), *chainContract)
				if err != nil {
					return fail(err)
				}
				s.OnlineSigners[role] = signer
			}
		}
		if *chainCheckedAt != "" {
			checked, err := time.Parse(time.RFC3339Nano, *chainCheckedAt)
			if err != nil || !*disclosureChain {
				return fail(fmt.Errorf("INVALID_CHAIN_STARTUP_CHECK"))
			}
			s.LocalChainCheckedAt = checked
		}
		if *disclosureLocal {
			s.LocalDisclosures = &disclosure.LocalLedger{Root: filepath.Join(project, "outputs", "disclosures")}
		}
		if *disclosureDemo {
			reader, id, err := disclosure.Demo()
			if err != nil {
				return fail(err)
			}
			s.DemoDisclosures, s.DemoDisclosureID = reader, id
			if s.Disclosures == nil {
				s.Disclosures = reader
			}
		}
		if *localModel != "" {
			if err := s.EnableLocalModel(*localModel); err != nil {
				return fail(err)
			}
		}
		if e := web.Listen(*addr, s, func(bound string) {
			if s.RealLedger != nil && s.LocalChainCheckedAt.IsZero() {
				fmt.Printf("在线链上 http://%s/?ledger=online\n", bound)
			}
			fmt.Printf("离线演练 http://%s/?ledger=offline\n", bound)
		}); e != nil {
			return fail(e)
		}
		return 0
	default:
		help()
		return 4
	}
}
func modelConfig(kind string) audit.ModelConfig {
	if kind == "deepseek" {
		c, err := audit.DeepSeekConfig(os.Getenv("AUDIT_DEEPSEEK_KEY"))
		if err != nil {
			return audit.ModelConfig{Kind: "deepseek-key-missing"}
		}
		return c
	}
	if kind == "local" {
		model := os.Getenv("AUDIT_LOCAL_MODEL")
		if model == "" {
			model = "qwen2.5-coder:7b"
		}
		c, err := audit.LocalModelConfig(model)
		if err == nil {
			return c
		}
		return audit.ModelConfig{Kind: "unsupported-local-model"}
	}
	in, _ := strconv.ParseFloat(os.Getenv("AUDIT_INPUT_PRICE_CNY"), 64)
	out, _ := strconv.ParseFloat(os.Getenv("AUDIT_OUTPUT_PRICE_CNY"), 64)
	return audit.ModelConfig{Kind: kind, Endpoint: os.Getenv("AUDIT_MODEL_ENDPOINT"), Model: os.Getenv("AUDIT_MODEL_NAME"), Key: os.Getenv("AUDIT_MODEL_KEY"), AllowLive: os.Getenv("AUDIT_ALLOW_LIVE") == "1", InputPrice: in, OutputPrice: out, PriceSource: os.Getenv("AUDIT_PRICE_SOURCE")}
}
func help() {
	fmt.Println("BYNS ChainMaker Go audit prototype\nCommands: version, scan, list, report, review, correct-content, content-review, content-review-template, rules, eval, anchor --mock, verify --mock, disclosure-plan, serve\nRun audit COMMAND -h for flags. No real model or chain is used by default.\nExit: 0 complete/no threshold or successful command; 2 findings; 3 incomplete; 4 failure; 5 verification failed.")
}
