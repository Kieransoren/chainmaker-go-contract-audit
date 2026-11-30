package web

import (
	"byns/audit/audit"
	"byns/audit/chainbridge"
	"byns/delivery/disclosure"
	"byns/delivery/presentation"
	"byns/delivery/review"
	"byns/delivery/verification"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed index.html
var page string

type Server struct {
	Store               audit.Store
	Work                string
	ExamplesDir         string
	Token               string
	LocalModel          audit.ModelConfig
	managedModels       *managedModels
	DeepSeekModel       audit.ModelConfig
	savedDeepSeekModel  audit.ModelConfig // guarded by mu
	RealLedger          audit.Ledger
	ChainID             string
	ChainContract       string
	projectPicker       *projectFilePicker
	Disclosures         disclosure.Reader
	DemoDisclosures     disclosure.Reader
	LocalDisclosures    *disclosure.LocalLedger
	OnlineSigners       map[string]*chainbridge.Bridge
	localRoleTokens     map[string]string
	DisclosureChainID   string
	LocalChainCheckedAt time.Time
	DisclosureContract  string
	DemoDisclosureID    string
	mu                  sync.Mutex
	jobs                map[string]*Job
	slots               chan struct{}
	chainSlot           chan struct{}
}
type Job struct {
	ID         string `json:"scan_id"`
	State      string `json:"state"`
	ReportID   string `json:"report_id,omitempty"`
	Error      string `json:"error,omitempty"`
	Warning    string `json:"warning,omitempty"`
	ViewMillis int64  `json:"view_ms,omitempty"`
}
type ScanInput struct {
	CheckpointID     string `json:"checkpoint_id,omitempty"`
	ResumeCheckpoint bool   `json:"resume_checkpoint,omitempty"`
	Project          string `json:"project"`
	Version          string `json:"version"`
	Parent           string `json:"parent"`
	Mode             string `json:"mode"`
	AI               string `json:"ai"`
	DeepSeekKey      string `json:"deepseek_key,omitempty"`
	Files            []struct {
		Path string `json:"path"`
		Text string `json:"text"`
	} `json:"files"`
}

func New(store audit.Store, work string) *Server {
	return &Server{
		Store: store, Work: work, Token: audit.NewID(), jobs: map[string]*Job{},
		slots: make(chan struct{}, 4), chainSlot: make(chan struct{}, 1),
		localRoleTokens: map[string]string{
			disclosure.LocalReporter: audit.NewID(), disclosure.LocalMaintainer: audit.NewID(), disclosure.LocalAdmin: audit.NewID(),
		},
	}
}
func (s *Server) EnableLocalModel(model string) error {
	c, err := audit.LocalModelConfig(model)
	if err != nil {
		return err
	}
	s.LocalModel = c
	return nil
}
func (s *Server) EnableDeepSeek(key string) error {
	c, err := audit.DeepSeekConfig(key)
	if err != nil {
		return err
	}
	s.DeepSeekModel = c
	return nil
}

func (s *Server) currentDeepSeek() (audit.ModelConfig, string) {
	s.mu.Lock()
	saved := s.savedDeepSeekModel
	s.mu.Unlock()
	if saved.AllowLive {
		return saved, "saved"
	}
	if s.DeepSeekModel.AllowLive {
		return s.DeepSeekModel, "host"
	}
	return audit.ModelConfig{}, "none"
}

func webDeepSeekConfig(key string) (audit.ModelConfig, error) {
	if len(key) > 512 || strings.IndexFunc(key, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
		return audit.ModelConfig{}, errors.New("DEEPSEEK_KEY_INVALID")
	}
	return audit.DeepSeekConfig(key)
}

func (s *Server) deepSeekSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		var request struct {
			Key string `json:"key"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := decode(r, &request); err != nil {
			failure(w, http.StatusBadRequest, "DEEPSEEK_KEY_INVALID")
			return
		}
		model, err := webDeepSeekConfig(strings.TrimSpace(request.Key))
		if err != nil {
			failure(w, http.StatusBadRequest, err.Error())
			return
		}
		s.mu.Lock()
		s.savedDeepSeekModel = model
		s.mu.Unlock()
	case http.MethodDelete:
		s.mu.Lock()
		s.savedDeepSeekModel = audit.ModelConfig{}
		s.mu.Unlock()
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		failure(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
		return
	}
	_, source := s.currentDeepSeek()
	send(w, http.StatusOK, map[string]string{"source": source})
}

func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.handle) }
func send(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func failure(w http.ResponseWriter, status int, code string) {
	send(w, status, map[string]string{"error": code})
}
func decode(r *http.Request, v interface{}) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	var extra interface{}
	if d.Decode(&extra) != io.EOF {
		return fmt.Errorf("trailing JSON")
	}
	return nil
}
func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		failure(w, 403, "HOST_REJECTED")
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
		failure(w, 403, "ORIGIN_REJECTED")
		return
	}
	if r.URL.Path == "/" && r.Method == http.MethodGet {
		_, readinessNotice := s.startupState()
		_, deepseekSource := s.currentDeepSeek()
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'nonce-"+s.Token+"'; style-src 'nonce-"+s.Token+"'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		t := template.Must(template.New("page").Parse(page))
		t.Execute(w, map[string]interface{}{"Token": s.Token, "LocalEnabled": s.LocalModel.AllowLive, "LocalModel": s.LocalModel.Model, "DeepSeekKeySource": deepseekSource, "ChainEnabled": s.RealLedger != nil, "ChainDisclosureEnabled": s.DisclosureChainID != "", "ChainSigningEnabled": len(s.OnlineSigners) == 3, "ChainContract": s.ChainContract, "ReadinessNotice": readinessNotice, "RuntimeVariant": presentation.RuntimeVariant, "ExamplesEnabled": s.ExamplesDir != "", "NativeProjectPicker": s.projectPicker != nil, "DisclosureEnabled": s.Disclosures != nil || s.LocalDisclosures != nil, "LocalDisclosureEnabled": s.LocalDisclosures != nil, "DemoDisclosureID": s.DemoDisclosureID, "MaxFiles": audit.MaxFiles, "MaxSourceKiB": audit.MaxBytes / 1024, "MaxChecksumKiB": audit.MaxChecksumBytes / 1024, "MaxGoLines": audit.MaxGoLines})
		return
	}
	if r.URL.Path == "/health" && r.Method == http.MethodGet {
		local := "disabled"
		if s.LocalModel.AllowLive {
			local = "local-only"
		}
		chain := "disabled"
		if s.RealLedger != nil {
			chain = "configured"
		}
		deepseek := "page-key-required"
		if model, _ := s.currentDeepSeek(); model.AllowLive {
			deepseek = "configured"
		}
		connection, _ := s.startupState()
		send(w, 200, map[string]string{"status": "ok", "runtime_variant": presentation.RuntimeVariant, "view_schema": presentation.ViewSchema, "pipeline_version": audit.UnifiedVersion, "delivery_build": audit.DeliveryBuild, "engine_source_digest": audit.EngineDigest(), "workers": "4", "live_model": local, "local_model": s.LocalModel.Model, "deepseek": deepseek, "real_chain": chain, "chain_contract": s.ChainContract, "chain_startup_tcp": connection})
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		failure(w, 404, "NOT_FOUND")
		return
	}
	if r.Header.Get("X-Audit-Token") != s.Token {
		failure(w, 403, "SESSION_REQUIRED")
		return
	}
	bodyLimit := int64(1024 * 1024)
	if r.Method == http.MethodPost && (r.URL.Path == "/api/scans" || r.URL.Path == "/api/verifications") {
		bodyLimit = audit.MaxSourceRequestBytes
	}
	r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)
	p := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if r.URL.Path == "/api/disclosures/local-identity" && r.Method == http.MethodPost && s.LocalDisclosures != nil {
		s.selectLocalDisclosureIdentity(w, r)
		return
	}
	if r.URL.Path == "/api/disclosures/local-worklist" && r.Method == http.MethodPost && s.LocalDisclosures != nil {
		s.localDisclosureWorklist(w, r)
		return
	}
	if len(p) == 4 && p[1] == "disclosures" && p[3] == "local-stage" && r.Method == http.MethodPost && s.LocalDisclosures != nil {
		s.advanceLocalDisclosure(w, r, p[2])
		return
	}
	if len(p) == 4 && p[1] == "disclosures" && p[3] == "local-review" && r.Method == http.MethodGet && s.LocalDisclosures != nil {
		s.localDisclosureReview(w, p[2])
		return
	}
	if len(p) == 4 && p[1] == "disclosures" && p[3] == "repair-example" && r.Method == http.MethodGet && s.LocalDisclosures != nil {
		s.localDisclosureRepairExample(w, p[2])
		return
	}
	if len(p) == 4 && p[1] == "disclosures" && p[3] == "repair-reports" && r.Method == http.MethodGet && s.LocalDisclosures != nil {
		s.localDisclosureRepairReports(w, p[2])
		return
	}
	if r.URL.Path == "/api/disclosures/chain-identity" && r.Method == http.MethodPost {
		s.onlineDisclosureIdentity(w, r)
		return
	}
	if len(p) == 4 && p[1] == "disclosures" && p[3] == "chain-stage" && r.Method == http.MethodPost {
		s.advanceOnlineDisclosure(w, r, p[2])
		return
	}
	if len(p) == 3 && p[1] == "disclosures" && r.Method == http.MethodGet {
		s.disclosureTimeline(w, r, p[2])
		return
	}
	if r.URL.Path == "/api/local-model" && (r.Method == http.MethodGet || r.Method == http.MethodPost) {
		s.localModelSelection(w, r)
		return
	}
	if r.URL.Path == "/api/deepseek-key" {
		s.deepSeekSettings(w, r)
		return
	}
	if r.URL.Path == "/api/local-file-picker" && (r.Method == http.MethodGet || r.Method == http.MethodPost || r.Method == http.MethodDelete) {
		s.localFilePicker(w, r)
		return
	}
	if r.URL.Path == "/api/report-history" && r.Method == http.MethodGet {
		s.reportHistory(w)
		return
	}
	if r.URL.Path == "/api/local-inputs" && r.Method == http.MethodGet {
		s.localInputs(w, r)
		return
	}
	if r.URL.Path == "/api/scans" && r.Method == http.MethodPost {
		s.scan(w, r)
		return
	}
	if len(p) == 3 && p[1] == "scans" && r.Method == http.MethodGet {
		s.mu.Lock()
		j, ok := s.jobs[p[2]]
		var copy Job
		if ok {
			copy = *j
		}
		s.mu.Unlock()
		if !ok {
			failure(w, 404, "NOT_FOUND")
			return
		}
		send(w, 200, copy)
		return
	}
	if r.URL.Path == "/api/reports" && r.Method == http.MethodGet {
		reports, e := s.Store.List()
		if e != nil {
			failure(w, 500, "STORE_UNAVAILABLE")
			return
		}
		send(w, 200, reports)
		return
	}
	if len(p) >= 3 && p[1] == "reports" && audit.ValidID(p[2]) {
		id := p[2]
		report, raw, e := s.Store.Load(id)
		if e != nil {
			failure(w, 404, "REPORT_NOT_FOUND")
			return
		}
		if len(p) == 3 && r.Method == http.MethodGet {
			send(w, 200, report)
			return
		}
		if len(p) == 4 && p[3] == "reading-data" && r.Method == http.MethodGet {
			expected := r.URL.Query().Get("expected_sha256")
			if expected != "" && !disclosure.ValidID(expected) {
				failure(w, 400, "INVALID_REPORT_HASH")
				return
			}
			data, err := presentation.ReadingBound(s.Store, id, expected)
			if errors.Is(err, presentation.ErrReportHashMismatch) {
				failure(w, 409, err.Error())
				return
			}
			if err != nil {
				failure(w, 409, "CONTENT_REVIEW_OR_READING_BINDING_INVALID")
				return
			}
			send(w, 200, data)
			return
		}
		if len(p) == 4 && p[3] == "disclosure-candidate" && r.Method == http.MethodGet && (s.Disclosures != nil || s.LocalDisclosures != nil) {
			s.disclosureCandidate(w, r, report)
			return
		}
		if len(p) == 4 && p[3] == "local-disclosure" && r.Method == http.MethodPost && s.LocalDisclosures != nil {
			s.registerLocalDisclosure(w, r, report, raw)
			return
		}
		if len(p) == 4 && p[3] == "disclosure-plan" && r.Method == http.MethodPost && s.Disclosures != nil {
			s.disclosurePlan(w, r, id)
			return
		}
		if len(p) == 4 && p[3] == "content-review" {
			if r.Method == http.MethodGet {
				state, err := review.Inspect(s.Store, id)
				if err != nil {
					failure(w, 409, "CONTENT_REVIEW_BINDING_INVALID")
					return
				}
				send(w, 200, state)
				return
			}
			if r.Method == http.MethodPost {
				body, err := io.ReadAll(io.LimitReader(r.Body, review.Limit+1))
				var q review.Request
				if err != nil || review.JSON(body, &q) != nil {
					failure(w, 400, "INVALID_CONTENT_REVIEW_JSON")
					return
				}
				state, err := review.Write(s.Store, id, q)
				if err != nil {
					failure(w, 409, err.Error())
					return
				}
				send(w, 201, state)
				return
			}
		}
		if len(p) == 4 && p[3] == "content-review-template" && r.Method == http.MethodGet {
			q, err := review.Template(s.Store, id, r.URL.Query().Get("actor"))
			if err != nil {
				failure(w, 409, err.Error())
				return
			}
			send(w, 200, q)
			return
		}
		if len(p) == 4 && p[3] == "behavior-validation" && r.Method == http.MethodGet {
			record, status, code := s.behaviorRecord(report, raw)
			if code != "" {
				failure(w, status, code)
				return
			}
			send(w, 200, record)
			return
		}
		if len(p) == 4 && p[3] == "chain-disclosure" && r.Method == http.MethodPost {
			s.registerOnlineDisclosure(w, r, report, raw)
			return
		}
		if len(p) == 4 && p[3] == "download" && r.Method == http.MethodGet {
			w.Header().Set("Content-Disposition", `attachment; filename="`+id+`.json"`)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Write(raw)
			return
		}
		if len(p) == 4 && p[3] == "raw-static" && r.Method == http.MethodGet {
			if report.Quality == nil || report.Quality.StaticOverflow == 0 {
				failure(w, 404, "NO_STATIC_OVERFLOW")
				return
			}
			dir, _ := s.Store.Dir(id)
			raw, e := os.ReadFile(filepath.Join(dir, "raw-static-findings.json"))
			if e != nil || audit.Hash(raw) != report.Quality.FullStaticSHA {
				failure(w, 409, "RAW_STATIC_BINDING_FAILED")
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="raw-static-findings.json"`)
			w.Write(raw)
			return
		}
		if len(p) == 4 && p[3] == "origins" && r.Method == http.MethodGet {
			send(w, 200, audit.OriginPresentations238(report))
			return
		}
		if len(p) == 4 && p[3] == "sdk-bindings" && r.Method == http.MethodGet {
			source, err := s.Store.Source(id)
			if err != nil {
				failure(w, 409, "SOURCE_BINDING_UNAVAILABLE")
				return
			}
			send(w, 200, audit.ReplayDelegationViews(source, report))
			return
		}
		if len(p) == 4 && p[3] == "markdown" && r.Method == http.MethodGet {
			view, err := presentation.Ensure(s.Store, id)
			if err != nil {
				failure(w, 409, "REPORT_SAVED_READING_VIEW_UNAVAILABLE")
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("X-Audit-Report-SHA256", view.Record.ReportSHA)
			w.Header().Set("X-Reading-View-Schema", presentation.ViewSchema)
			w.Header().Set("X-Delivery-Runtime", presentation.RuntimeVariant)
			w.Write(view.Markdown)
			return
		}
		if len(p) == 4 && p[3] == "reviews" && r.Method == http.MethodPost {
			var q struct {
				FindingID string `json:"finding_id"`
				Decision  string `json:"decision"`
				Reason    string `json:"reason"`
			}
			if decode(r, &q) != nil {
				failure(w, 400, "INVALID_JSON")
				return
			}
			next, e := s.Store.Review(id, q.FindingID, q.Decision, q.Reason)
			if e != nil {
				failure(w, 400, "REVIEW_FAILED")
				return
			}
			send(w, 201, next)
			return
		}
		if len(p) == 4 && p[3] == "content-corrections" && r.Method == http.MethodPost {
			var q audit.CorrectionRequest
			if decode(r, &q) != nil {
				failure(w, 400, "INVALID_CORRECTION_JSON")
				return
			}
			next, e := s.Store.CorrectContent(id, q)
			if e != nil {
				failure(w, 400, "CONTENT_CORRECTION_REJECTED")
				return
			}
			send(w, 201, next)
			return
		}
		if len(p) == 4 && p[3] == "mock-anchor" && r.Method == http.MethodPost {
			receipt, e := audit.Submit(r.Context(), s.Store, id, s.ledger())
			if e != nil {
				failure(w, 400, "MOCK_ANCHOR_FAILED")
				return
			}
			send(w, 200, receipt)
			return
		}
		if len(p) == 4 && p[3] == "mock-anchor-related" && r.Method == http.MethodPost {
			receipt, err := s.mockAnchorWithRelated(r.Context(), report)
			if err != nil {
				failure(w, http.StatusConflict, err.Error())
				return
			}
			send(w, 200, receipt)
			return
		}
		if len(p) == 4 && (p[3] == "chain-anchor" || p[3] == "chain-verify") && r.Method == http.MethodPost {
			ledger, ok := s.acquireChain(w)
			if !ok {
				return
			}
			defer func() { <-s.chainSlot }()
			ctx, cancel := context.WithTimeout(r.Context(), chainRequestTimeout)
			defer cancel()
			if p[3] == "chain-verify" {
				send(w, 200, ledger.verify(ctx, raw, id))
				return
			}
			expected := audit.AnchorFrom(report, raw)
			ledger.expected, ledger.engineDigest = &expected, report.EngineDigest
			receipt, e := audit.Submit(ctx, s.Store, id, ledger)
			if ledger.relatedAnchorError(w) {
				return
			}
			if e != nil {
				failure(w, 400, "CHAIN_ANCHOR_FAILED")
				return
			}
			send(w, 200, receipt)
			return
		}
		if len(p) == 4 && p[3] == "mock-verify" && r.Method == http.MethodPost {
			send(w, 200, audit.Verify(r.Context(), raw, id, s.ledger()))
			return
		}
	}
	if r.URL.Path == "/api/verifications" && r.Method == http.MethodPost {
		var q struct {
			ID           string          `json:"report_id"`
			Raw          string          `json:"raw"`
			Backend      string          `json:"backend"`
			SourceFiles  json.RawMessage `json:"source_files,omitempty"`
			CurrentRules bool            `json:"verify_current_rules,omitempty"`
		}
		if decode(r, &q) != nil {
			failure(w, 400, "INVALID_JSON")
			return
		}
		options := verification.Options{CurrentRules: q.CurrentRules}
		if q.Backend != "" && q.Backend != "mock" && q.Backend != "chainmaker-sdk" {
			failure(w, 400, "UNKNOWN_BACKEND")
			return
		}
		if q.SourceFiles != nil {
			digest, err := verification.UploadDigest(q.SourceFiles)
			if err != nil {
				if errors.Is(err, verification.ErrSourceLimit) {
					failure(w, 413, "SOURCE_LIMIT")
				} else {
					failure(w, 400, "INVALID_VERIFICATION_SOURCE")
				}
				return
			}
			options.SourceDigest = digest
		}
		if q.Backend == "chainmaker-sdk" {
			ledger, ok := s.acquireChain(w)
			if !ok {
				return
			}
			defer func() { <-s.chainSlot }()
			ctx, cancel := context.WithTimeout(r.Context(), chainRequestTimeout)
			defer cancel()
			v := ledger.verify(ctx, []byte(q.Raw), q.ID)
			v.Result = verification.Apply(v.Verification, []byte(q.Raw), options)
			send(w, 200, v)
			return
		}
		send(w, 200, verification.Apply(audit.Verify(r.Context(), []byte(q.Raw), q.ID, s.ledger()), []byte(q.Raw), options))
		return
	}
	failure(w, 404, "NOT_FOUND")
}
func (s *Server) ledger() audit.MockLedger {
	return audit.MockLedger{Path: filepath.Join(filepath.Dir(s.Store.Root), "mockchain", "ledger.json")}
}
func (s *Server) scan(w http.ResponseWriter, r *http.Request) {
	var q ScanInput
	if err := decode(r, &q); err != nil {
		failure(w, 400, "INVALID_JSON_OR_BODY_LIMIT")
		return
	}
	deepseekKey := strings.TrimSpace(q.DeepSeekKey)
	q.DeepSeekKey = ""
	if len(q.Files) == 0 || len(q.Files) > audit.MaxFiles+4 || q.Project == "" || len(q.Project) > 128 || len(q.Version) > 64 {
		failure(w, 400, "INPUT_LIMIT")
		return
	}
	if q.AI != "off" && q.AI != "mock" && q.AI != "deepseek" && !(q.AI == "local" && s.LocalModel.AllowLive) && !(q.AI == "gguf" && s.managedModels != nil) {
		failure(w, 403, "LIVE_MODEL_DISABLED")
		return
	}
	if q.Mode == "" {
		q.Mode = "audit"
	}
	if q.Mode != "audit" && q.Mode != "rule" && q.Mode != "llm" && q.Mode != "hybrid" && q.Mode != "assist" {
		failure(w, 400, "INVALID_MODE")
		return
	}
	if q.AI == "deepseek" && q.Mode != "assist" && q.Mode != "audit" {
		failure(w, 400, "DEEPSEEK_ASSIST_ONLY")
		return
	}
	if (q.CheckpointID != "" || q.ResumeCheckpoint) && (q.Mode != "audit" || !audit.ValidID(q.CheckpointID)) {
		failure(w, 400, "RECOVERY_AUDIT_MODE_AND_ID_REQUIRED")
		return
	}
	if q.Parent != "" {
		if !audit.ValidID(q.Parent) {
			failure(w, http.StatusBadRequest, "SCAN_PARENT_ID_INVALID")
			return
		}
		if _, _, err := s.Store.Load(q.Parent); err != nil {
			failure(w, http.StatusBadRequest, "SCAN_PARENT_UNAVAILABLE")
			return
		}
	}
	seen := map[string]bool{}
	var budget audit.InputBudget
	for _, f := range q.Files {
		key := strings.ToLower(f.Path)
		if !audit.SafeRelative(f.Path) || seen[key] || !(strings.HasSuffix(f.Path, ".go") || f.Path == "audit-policy.json" || audit.IsModuleMetadata(f.Path) || f.Path == "go.work") {
			failure(w, 400, "INVALID_SOURCE_PATH")
			return
		}
		seen[key] = true
		if !budget.Add(f.Path, int64(len(f.Text))) {
			failure(w, 413, "SOURCE_LIMIT")
			return
		}
		if f.Path == "audit-policy.json" && !json.Valid([]byte(f.Text)) {
			failure(w, http.StatusBadRequest, "SCAN_POLICY_JSON_INVALID")
			return
		}
	}
	model := audit.ModelConfig{Kind: q.AI}
	releaseModel := func() {}
	switch q.AI {
	case "local":
		model = s.LocalModel
	case "deepseek":
		model, _ = s.currentDeepSeek()
		if deepseekKey != "" {
			// Use an official-provider configuration local to this scan.
			var err error
			model, err = webDeepSeekConfig(deepseekKey)
			if err != nil {
				failure(w, http.StatusBadRequest, "DEEPSEEK_KEY_INVALID")
				return
			}
		}
		if !model.AllowLive {
			failure(w, http.StatusBadRequest, "DEEPSEEK_KEY_REQUIRED")
			return
		}
	case "gguf":
		var release func()
		model, release = s.managedModels.acquire()
		if release == nil {
			failure(w, http.StatusConflict, "LOCAL_MODEL_NOT_READY_OR_BUSY")
			return
		}
		releaseModel = release
	}
	started := false
	defer func() {
		if !started {
			releaseModel()
		}
	}()
	select {
	case s.slots <- struct{}{}:
	default:
		failure(w, 429, "WORKER_BUSY")
		return
	}
	if err := os.MkdirAll(s.Work, 0700); err != nil {
		<-s.slots
		failure(w, 500, "UPLOAD_UNAVAILABLE")
		return
	}
	dir, err := os.MkdirTemp(s.Work, "upload-")
	if err != nil {
		<-s.slots
		failure(w, 500, "UPLOAD_UNAVAILABLE")
		return
	}
	for _, f := range q.Files {
		if err = audit.AtomicWrite(filepath.Join(dir, filepath.FromSlash(f.Path)), []byte(f.Text)); err != nil {
			os.RemoveAll(dir)
			<-s.slots
			failure(w, 500, "UPLOAD_FAILED")
			return
		}
	}
	id := audit.NewID()
	s.mu.Lock()
	s.jobs[id] = &Job{ID: id, State: "QUEUED"}
	s.mu.Unlock()
	started = true
	go func() {
		defer releaseModel()
		defer func() { os.RemoveAll(dir); <-s.slots }()
		s.mu.Lock()
		s.jobs[id].State = "RUNNING"
		s.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		report, e := audit.Run(ctx, s.Store, audit.Request{Path: dir, Project: q.Project, Version: q.Version, Parent: q.Parent, Mode: q.Mode, Model: model, CheckpointID: q.CheckpointID, ResumeCheckpoint: q.ResumeCheckpoint})
		viewMillis := int64(0)
		viewWarning := ""
		if e == nil {
			viewStart := time.Now()
			_, viewErr := presentation.Ensure(s.Store, report.ID)
			viewMillis = time.Since(viewStart).Milliseconds()
			if viewErr != nil {
				viewWarning = "REPORT_SAVED_READING_VIEW_UNAVAILABLE"
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if e != nil {
			s.jobs[id].State = "FAILED"
			s.jobs[id].Error = "INPUT_OR_ANALYSIS_FAILED"
		} else {
			s.jobs[id].State = "READY"
			s.jobs[id].ReportID = report.ID
			s.jobs[id].Warning = viewWarning
			s.jobs[id].ViewMillis = viewMillis
		}
	}()
	send(w, 202, Job{ID: id, State: "QUEUED"})
}

const chainRequestTimeout = 120 * time.Second

func writeTimeout(s *Server) time.Duration {
	if s.RealLedger != nil || s.DisclosureChainID != "" {
		return chainRequestTimeout + 15*time.Second
	}
	return 15 * time.Second
}

func Listen(address string, s *Server, ready ...func(string)) error {
	host, _, e := net.SplitHostPort(address)
	if e != nil {
		return e
	}
	if host != "127.0.0.1" && host != "::1" {
		return fmt.Errorf("listen address must be an explicit loopback IP")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	server := &http.Server{Addr: address, Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: writeTimeout(s), IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 * 1024}
	for _, onReady := range ready {
		onReady(listener.Addr().String())
	}
	if s.managedModels == nil {
		return server.Serve(listener)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	defer s.managedModels.close()
	go func() {
		<-ctx.Done()
		_ = server.Close()
	}()
	err = server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}
