package main

import (
	"byns/audit/audit"
	"byns/audit/chainbridge"
	"byns/audit/evaluation"
	"byns/audit/web"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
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
		emit(map[string]string{"pipeline_version": audit.UnifiedVersion, "delivery_build": audit.DeliveryBuild, "engine_source_digest": audit.EngineDigest(), "core_rule_engine_version": audit.EngineVersion})
		return 0
	case "scan":
		p := fs.String("path", "", "source directory or .go file")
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
		r, e := audit.Run(ctx, store, audit.Request{Path: *p, Project: *name, Version: *version, Parent: *parent, Mode: *mode, Model: c})
		if e != nil {
			return fail(e)
		}
		emit(map[string]interface{}{"report_id": r.ID, "findings": len(r.Findings), "alerts": len(r.Alerts), "gate": r.Gate, "ai_status": r.AIStatus, "report": filepath.Join(store.Root, r.ID, "report.json")})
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
		r, b, e := store.Load(*id)
		if e != nil {
			return fail(e)
		}
		if *format == "markdown" {
			fmt.Print(audit.Markdown(r))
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
		emit(map[string]string{"report_id": r.ID, "supersedes": r.Supersedes})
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
		if fs.Parse(args) != nil {
			return 4
		}
		if !*mock {
			return fail(fmt.Errorf("choose explicit backend; real chain validation is pending authorization"))
		}
		b, e := os.ReadFile(*p)
		if e != nil {
			return fail(e)
		}
		v := audit.Verify(ctx, b, *id, audit.MockLedger{Path: filepath.Join(project, "outputs", "mockchain", "ledger.json")})
		emit(v)
		if v.Status == "MOCK_MATCH" {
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
	case "serve":
		addr := fs.String("listen", "127.0.0.1:8787", "loopback address")
		localModel := fs.String("local-model", "", "enable one project-supported local Ollama model")
		deepseek := fs.Bool("deepseek", false, "enable explicitly selected official DeepSeek using host environment credential")
		bridgeBinary := fs.String("chain-bridge", "", "trusted SDK bridge executable (absolute path)")
		chainConfig := fs.String("chain-config", "", "trusted publisher SDK configuration (absolute path)")
		chainContract := fs.String("chain-contract", "", "dedicated audit_ registry contract")
		if fs.Parse(args) != nil {
			return 4
		}
		s := web.New(store, filepath.Join(project, "work", "uploads"))
		if *deepseek {
			if err := s.EnableDeepSeek(os.Getenv("AUDIT_DEEPSEEK_KEY")); err != nil {
				return fail(err)
			}
		}
		if *bridgeBinary != "" || *chainConfig != "" || *chainContract != "" {
			ledger, err := chainbridge.New(*bridgeBinary, *chainConfig, *chainContract)
			if err != nil {
				return fail(err)
			}
			s.RealLedger, s.ChainContract = ledger, *chainContract
		}
		if *localModel != "" {
			if err := s.EnableLocalModel(*localModel); err != nil {
				return fail(err)
			}
		}
		fmt.Printf("BYNS local audit: http://%s (local model=%s; dedicated chain=%s)\n", *addr, *localModel, *chainContract)
		if e := web.Listen(*addr, s); e != nil {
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
	fmt.Println("BYNS ChainMaker Go audit prototype\nCommands: version, scan, list, report, review, rules, eval, anchor --mock, verify --mock, serve\nRun audit COMMAND -h for flags. No real model or chain is used by default.\nExit: 0 complete/no threshold or successful command; 2 findings; 3 incomplete; 4 failure; 5 verification failed.")
}
