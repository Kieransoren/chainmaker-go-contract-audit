package web

import (
	"byns/audit/audit"
	"byns/audit/chainbridge"
	"byns/audit/registry"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

type queryOnlyLedger struct{ calls int }

func (*queryOnlyLedger) Name() string { return "chainmaker-sdk" }
func (l *queryOnlyLedger) Query(context.Context, string) (registry.Anchor, error) {
	l.calls++
	return registry.Anchor{}, fmt.Errorf("NOT_FOUND")
}
func (*queryOnlyLedger) Submit(context.Context, registry.Anchor) (registry.Anchor, error) {
	panic("verification must never write")
}
func (*queryOnlyLedger) EvidenceFor(context.Context, registry.Anchor) (audit.ChainEvidence, error) {
	panic("invalid report must not request proof")
}
func (*queryOnlyLedger) Identity(context.Context, string) (chainbridge.RegistryIdentity, error) {
	panic("verification must not use write preflight")
}

func TestRealVerificationRequiresConfiguredBackend(t *testing.T) {
	s := New(audit.Store{Root: t.TempDir()}, t.TempDir())
	request := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/verifications", strings.NewReader(body))
		r.Host = "localhost:8080"
		r.Header.Set("X-Audit-Token", s.Token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	if w := request(`{"report_id":"x","raw":"{}","backend":"chainmaker-sdk"}`); w.Code != 403 {
		t.Fatal(w.Body.String())
	}
	if w := request(`{"report_id":"x","raw":"{}","backend":"arbitrary"}`); w.Code != 400 {
		t.Fatal(w.Body.String())
	}
	if w := request(`{"report_id":"x","raw":"{}","backend":"mock","config":"attacker.yml"}`); w.Code != 400 {
		t.Fatal(w.Body.String())
	}
	ledger := &queryOnlyLedger{}
	s.RealLedger = ledger
	s.ChainID = "chain1"
	s.ChainContract = "audit_byns_v01"
	if w := request(`{"report_id":"x","raw":"{}","backend":"chainmaker-sdk"}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"backend":"chainmaker-sdk"`) || ledger.calls != 0 {
		t.Fatal("invalid report was queried or wrong backend", w.Body.String())
	}
}

func TestLocalSessionAndInputBoundaries(t *testing.T) {
	s := New(audit.Store{Root: filepath.Join(t.TempDir(), "runs")}, filepath.Join(t.TempDir(), "uploads"))
	cases := []struct {
		method, path, body, host, origin, token string
		status                                  int
	}{
		{"GET", "/health", "", "localhost:8080", "", "", 200},
		{"GET", "/", "", "localhost:8080", "", "", 200},
		{"GET", "/api/reports", "", "localhost:8080", "", "", 403},
		{"GET", "/api/reports", "", "evil.example", "", s.Token, 403},
		{"POST", "/api/scans", `{}`, "localhost:8080", "https://evil.example", s.Token, 403},
		{"POST", "/api/scans", `{"project":"test","mode":"rule","ai":"off","files":[{"path":"../secret.go","text":"package p"}]}`, "localhost:8080", "", s.Token, 400},
		{"POST", "/api/scans", `{"project":"test","mode":"hybrid","ai":"live","files":[{"path":"main.go","text":"package p"}]}`, "localhost:8080", "", s.Token, 403},
		{"POST", "/api/scans", `{"project":"test","mode":"hybrid","ai":"local","files":[{"path":"main.go","text":"package p"}]}`, "localhost:8080", "", s.Token, 403},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		r.Host = c.host
		r.Header.Set("X-Audit-Token", c.token)
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != c.status {
			t.Fatalf("%s %s got %d: %s", c.method, c.path, w.Code, w.Body.String())
		}
		if c.path == "/" && w.Code == http.StatusOK && (!strings.Contains(w.Body.String(), "nonce=") || w.Header().Get("Content-Security-Policy") == "") {
			t.Fatal("missing browser policy")
		}
	}
}

func TestLocalModelDoesNotEnableRemoteRoute(t *testing.T) {
	s := New(audit.Store{Root: t.TempDir()}, t.TempDir())
	if s.EnableLocalModel("https://example.com/model") == nil {
		t.Fatal("arbitrary model accepted")
	}
	if err := s.EnableLocalModel("qwen2.5-coder:1.5b"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", "/health"} {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = "localhost:8080"
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "qwen2.5-coder:1.5b") {
			t.Fatal(w.Body.String())
		}
	}
	r := httptest.NewRequest("POST", "/api/scans", strings.NewReader(`{"project":"test","mode":"hybrid","ai":"live","files":[{"path":"main.go","text":"package p"}]}`))
	r.Host = "localhost:8080"
	r.Header.Set("X-Audit-Token", s.Token)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("local configuration enabled remote request")
	}
}

func TestScanInputErrorsIdentifyParentAndPolicy(t *testing.T) {
	s := New(audit.Store{Root: t.TempDir()}, t.TempDir())
	for _, test := range []struct {
		parent, policy, expected string
	}{
		{"short", "{}", "SCAN_PARENT_ID_INVALID"},
		{strings.Repeat("0", 32), "{}", "SCAN_PARENT_UNAVAILABLE"},
		{"", "{invalid", "SCAN_POLICY_JSON_INVALID"},
	} {
		body := audit.JSON(map[string]interface{}{
			"project": "repair", "mode": "audit", "ai": "off", "parent": test.parent,
			"files": []map[string]string{
				{"path": "main.go", "text": "package p"},
				{"path": "audit-policy.json", "text": test.policy},
			},
		})
		req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(string(body)))
		req.Host = "localhost:8080"
		req.Header.Set("X-Audit-Token", s.Token)
		result := httptest.NewRecorder()
		s.Handler().ServeHTTP(result, req)
		if result.Code != http.StatusBadRequest || !strings.Contains(result.Body.String(), test.expected) {
			t.Fatalf("expected %s, got %d %s", test.expected, result.Code, result.Body.String())
		}
	}
	if len(s.jobs) != 0 {
		t.Fatal("input error created a scan job")
	}
}
