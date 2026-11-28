package audit

import (
	"context"
	"os"
	"testing"
)

func loadRule041WordingSnapshot(t *testing.T, variable string) *unifiedSession {
	t.Helper()
	path := os.Getenv(variable)
	if path == "" {
		t.Skip("requires the frozen source snapshot")
	}
	s := &unifiedSession{q: Request{Path: path}, r: Report{Quality: &QualityReport{}}}
	if err := snapshotStage(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRule041ReportWordingReplay(t *testing.T) {
	s := loadRule041WordingSnapshot(t, "AUDIT_RULE041_REPLAY_WORDING")
	rows := s.r.Quality.BusinessChecks
	if len(rows) != 1 || rows[0].ReplayConditions == nil || !delegatedReplayCanonical(s.source, rows[0]) {
		t.Fatal("snapshot must carry one canonical replay condition")
	}
	c := rows[0]
	role := c.ReplayConditions.PayloadKey
	premise := "对应 " + role + " 的标记键在读取视图中为空"
	for _, control := range []struct {
		name, input string
		want        bool
	}{
		{"repeated_read", "前提是正常到达调用，且第二次调用时" + premise + "（仅为场景前提）。", true},
		{"first_only", "且第一次调用时" + premise + "。", false},
		{"foreign_role", "且第二次调用时对应 unrelated 的标记键在读取视图中为空。", false},
		{"foreign_view", "且第二次调用时对应 " + role + " 的标记键在其他视图中为空。", false},
		{"empty_key_text", "且第二次调用时对应 " + role + " 的标记键本身为空。", false},
		{"alternative", "且第二次调用时" + premise + "，或者为非空值。", false},
		{"negated", "无需认为第二次调用时" + premise + "。", false},
	} {
		t.Run(control.name, func(t *testing.T) {
			if got := replayEmptyAttemptCondition(c, control.input); got != control.want {
				t.Fatalf("read value check returned %v, want %v", got, control.want)
			}
		})
	}
}

func TestRule041ReportWordingNumeric(t *testing.T) {
	s := loadRule041WordingSnapshot(t, "AUDIT_RULE041_NUMERIC_WORDING")
	rows := unsignedRouteFindings(s.source)
	if len(rows) != 1 {
		t.Fatal("snapshot must carry one bound numeric route")
	}
	finding := rows[0]
	for _, control := range []struct {
		name, reason string
		want         bool
	}{
		{"outcome_assertion", "该值通过源码检查，最终存储为窄化值。未验证链上提交。", true},
		{"unconfirmed_outcome", "无法确认最终存储。", false},
		{"source_argument", "该值到达状态写入调用并成为传入参数。", false},
	} {
		t.Run(control.name, func(t *testing.T) {
			changed := finding
			changed.Reason = control.reason
			failures := ledgerEffectProseFailures(s.source, changed, "")
			if got := len(failures) != 0; got != control.want {
				t.Fatalf("ledger wording check returned %v, want %v", got, control.want)
			}
		})
	}
}
