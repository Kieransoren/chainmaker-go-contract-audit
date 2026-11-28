package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnsignedRouteRecoversCandidateWhenDiscoveryOmitsIt(t *testing.T) {
	root := os.Getenv("AUDIT_NUMERIC_ROUTE_CORPUS")
	if root == "" {
		t.Skip("requires pinned authored regression fixtures")
	}
	for _, item := range []struct {
		id           string
		numeric, sdk bool
	}{
		{"25948f36de78", true, false}, {"b17f0f82badd", false, false},
		{"7b235020b417", true, true}, {"728f88bc0905", false, false},
	} {
		t.Run(item.id, func(t *testing.T) {
			report := numericRouteReport(t, filepath.Join(root, item.id))
			var numeric, sdk int
			for _, c := range report.Quality.Candidates {
				switch c.Draft.Category {
				case "CM-G05":
					numeric++
					if c.Original.Origin != "SOURCE_TOOL" || c.Original.Evidence.File != "normalize.go" ||
						strings.Contains(strings.Join(c.Checks, ","), "CATEGORY_EVIDENCE_OPERATION_MISMATCH") {
						t.Fatal("numeric candidate lacks bound conversion evidence", c.Checks)
					}
				case "CM-G04":
					sdk++
				}
			}
			if (numeric == 1) != item.numeric || numeric > 1 || (sdk > 0) != item.sdk {
				t.Fatalf("unexpected source candidates: numeric=%d SDK=%d", numeric, sdk)
			}
		})
	}
}

func TestUnsignedRouteRequiresPolicyAndReachableStateValue(t *testing.T) {
	root := os.Getenv("AUDIT_NUMERIC_ROUTE_CORPUS")
	if root == "" {
		t.Skip("requires pinned authored regression fixtures")
	}
	base, err := SnapshotDir(filepath.Join(root, "25948f36de78"))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct{ name, file, from, to string }{
		{"unbound_policy", "audit-policy.json", `"amount"`, `"unrelated"`},
		{"not_dispatched", "entry.go", `return execute(chain.Instance.GetArgs())`, `return chain.Error("inactive")`},
		{"unrelated_state_value", "storage.go", `PutState("records", key, value)`, `PutState("records", key, "fixed")`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, file := range base.Manifest.Files {
				data := file.Data
				if file.Path == test.file {
					if strings.Count(string(data), test.from) != 1 {
						t.Fatal("fixture anchor changed")
					}
					data = []byte(strings.Replace(string(data), test.from, test.to, 1))
				}
				if err := os.WriteFile(filepath.Join(dir, file.Path), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			report := numericRouteReport(t, dir)
			for _, f := range report.Findings {
				if f.Category == "CM-G05" && f.Origin == "SOURCE_TOOL" {
					t.Fatal("source tool asserted an unbound candidate")
				}
			}
		})
	}
}

func numericRouteReport(t *testing.T, path string) Report {
	t.Helper()
	caller := func(_ context.Context, _ ModelConfig, _ string, data, target interface{}) (Usage, error) {
		switch out := target.(type) {
		case *ModelOutput:
			out.Findings = []ModelFinding{}
		case *ReviewOutput:
			raw, err := json.Marshal(data)
			var request struct {
				Candidates []struct {
					ID string `json:"candidate_id"`
				} `json:"candidates"`
			}
			if err != nil || json.Unmarshal(raw, &request) != nil {
				t.Fatal("review context is not serializable")
			}
			out.Decisions = []ReviewDecision{}
			for _, c := range request.Candidates {
				out.Decisions = append(out.Decisions, ReviewDecision{ID: c.ID, Disposition: "unresolved",
					Basis: "离线复测保留源码候选。"})
			}
		default:
			t.Fatalf("unexpected model stage type %T", target)
		}
		return Usage{Requests: 1, CostKnownUSD: true}, nil
	}
	r, err := runUnified(context.Background(), Store{Root: t.TempDir()},
		Request{Project: "unsigned-route", Path: path, Mode: "audit", Model: qualityTestConfig()}, caller)
	if err != nil || r.Quality == nil || r.Quality.SourceExecuted || r.Gate != "REVIEW_REQUIRED" {
		t.Fatalf("unexpected source audit state: %v", err)
	}
	return r
}
