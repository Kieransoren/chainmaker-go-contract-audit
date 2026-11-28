package web

import (
	"byns/audit/audit"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadinessIsDatedTCPObservationOnly(t *testing.T) {
	root := t.TempDir()
	s := New(audit.Store{Root: filepath.Join(root, "runs")}, filepath.Join(root, "uploads"))
	path := filepath.Join(root, "startup-readiness.json")
	for _, c := range []struct {
		name, status, want string
		age                time.Duration
	}{
		{"offline", "unavailable", "unavailable", 0},
		{"listening is not identity", "listening", "listening", 0},
		{"stale", "unavailable", "stale", 25 * time.Hour},
		{"future", "listening", "stale", -2 * time.Hour},
		{"unknown", "healthy", "not_checked", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			data := map[string]interface{}{"checked_at": time.Now().Add(-c.age).UTC().Format(time.RFC3339Nano), "chain_tcp": c.status, "chain_identity_verified": true}
			if err := audit.AtomicWrite(path, audit.JSON(data)); err != nil {
				t.Fatal(err)
			}
			state, notice := s.startupState()
			if state != c.want {
				t.Fatal(state, c.want)
			}
			if c.status == "listening" && c.age == 0 && !strings.Contains(notice, "仍需查询核验") {
				t.Fatal("TCP became identity proof")
			}
			r := httptest.NewRequest("GET", "/health", nil)
			r.Host = "localhost:8080"
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"chain_startup_tcp":"`+c.want+`"`) {
				t.Fatal(w.Body.String())
			}
		})
	}
	os.WriteFile(path, []byte("not JSON"), 0600)
	if state, _ := s.startupState(); state != "not_checked" {
		t.Fatal("bad record accepted")
	}
	os.WriteFile(path, []byte(strings.Repeat("x", 20000)), 0600)
	if state, _ := s.startupState(); state != "not_checked" {
		t.Fatal("oversized record accepted")
	}
}

func TestUserFacingShanghaiDateCrossesUTCDayBoundary(t *testing.T) {
	utc := time.Date(2026, 10, 28, 18, 0, 0, 0, time.UTC)
	if got := displayShanghaiTime(utc); got != "2026-10-29 02:00:00 北京时间" {
		t.Fatal(got)
	}
}
