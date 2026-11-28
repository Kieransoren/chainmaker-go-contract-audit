package registry

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestDisclosureLifecycleAndGovernance(t *testing.T) {
	r := Registry{KV: Memory{}}
	admin := Context{Subject: strings.Repeat("a", 64), TxID: "tx-admin", Timestamp: "101"}
	reporter := Context{Subject: strings.Repeat("b", 64), TxID: "tx-reporter", Timestamp: "102"}
	maintainer := Context{Subject: strings.Repeat("c", 64), TxID: "tx-maintainer", Timestamp: "103"}
	visitor := Context{Subject: strings.Repeat("d", 64), TxID: "tx-visitor", Timestamp: "104"}
	call := func(ctx Context, method string, req interface{}, expected string) []byte {
		t.Helper()
		result, err := r.Handle(ctx, method, payload(req))
		if expected != "" {
			if err == nil || err.Error() != expected {
				t.Fatalf("%s: expected %s, got %v", method, expected, err)
			}
		} else if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		return result
	}
	if _, err := r.Init(admin); err != nil {
		t.Fatal(err)
	}
	call(visitor, "setDisclosureMaintainer", Request{Subject: visitor.Subject}, "FORBIDDEN")
	call(admin, "setDisclosureMaintainer", Request{Subject: maintainer.Subject}, "")
	call(admin, "setPublisher", Request{Subject: reporter.Subject, Enabled: true}, "")
	rules := Request{ID: "disclosure-demo", Version: "1", Digest: Hash([]byte("rules")), EngineDigest: Hash([]byte("build"))}
	call(visitor, "registerRuleSet", rules, "FORBIDDEN")
	call(admin, "registerRuleSet", rules, "")
	changed := rules
	changed.Digest = Hash([]byte("other rules"))
	call(admin, "registerRuleSet", changed, "CONFLICT")
	originalRule := call(Context{}, "getRuleSet", rules, "")
	originalReport := Anchor{ReportID: strings.Repeat("1", 32), ReportHash: Hash([]byte("reviewed report")),
		SourceDigest: Hash([]byte("reviewed source")), RulesetID: rules.ID, RulesetVersion: rules.Version,
		RuleDigest: rules.Digest, Schema: "1.0", AnalysisStatus: "PATTERN_SCAN_COMPLETE"}
	anchored := call(reporter, "anchorReport", Request{Anchor: &originalReport}, "")
	call(reporter, "setRuleSetStatus", rules, "FORBIDDEN")
	call(admin, "setRuleSetStatus", rules, "")
	if bytes.Equal(originalRule, call(Context{}, "getRuleSet", rules, "")) {
		t.Fatal("rule did not change status")
	}
	repair := originalReport
	repair.ReportID, repair.Parent = strings.Repeat("2", 32), originalReport.ReportID
	repair.SourceDigest, repair.ReportHash = Hash([]byte("new source")), Hash([]byte("rescan report"))
	call(reporter, "anchorReport", Request{Anchor: &repair}, "RULESET_INACTIVE")
	rules.Active = true
	call(admin, "setRuleSetStatus", rules, "")
	reporter.TxID = "tx-rescan-anchor"
	call(reporter, "anchorReport", Request{Anchor: &repair}, "")

	commitment := Hash([]byte("fixture commitment"))
	registration := DisclosureRegistration{ReportID: originalReport.ReportID, ReportDigest: originalReport.ReportHash,
		FindingDigest: commitment, ReviewDigest: Hash([]byte("review record"))}
	id := DisclosureID(originalReport.ReportID, commitment)
	lookup := Request{ID: id}
	call(Context{}, "getDisclosure", lookup, "NOT_FOUND")
	call(visitor, "registerDisclosure", registration, "FORBIDDEN")
	tampered := registration
	tampered.ReportDigest = Hash([]byte("edited report"))
	call(reporter, "registerDisclosure", tampered, "REPORT_DIGEST_MISMATCH")
	reporter.TxID, reporter.Timestamp = "tx-registration", "110"
	registered := call(reporter, "registerDisclosure", registration, "")
	reporter.TxID = "tx-registration-retry"
	if got := call(reporter, "registerDisclosure", registration, ""); !bytes.Equal(registered, got) {
		t.Fatal("registration retry replaced the existing record")
	}
	tampered = registration
	tampered.ReviewDigest = Hash([]byte("edited review"))
	call(reporter, "registerDisclosure", tampered, "CONFLICT")

	fix := DisclosureAdvance{ID: id, State: Fixed, EvidenceDigest: repair.ReportHash, FixReportID: repair.ReportID}
	call(maintainer, "advanceDisclosure", fix, "INVALID_STAGE_ORDER")
	ack := DisclosureAdvance{ID: id, State: Acknowledged, EvidenceDigest: Hash([]byte("acknowledgment"))}
	call(reporter, "advanceDisclosure", ack, "FORBIDDEN")
	withBrief := ack
	withBrief.PublicBrief = "private preview"
	call(maintainer, "advanceDisclosure", withBrief, "UNEXPECTED_STAGE_FIELDS")
	maintainer.TxID, maintainer.Timestamp = "tx-ack", "111"
	acknowledged := call(maintainer, "advanceDisclosure", ack, "")
	if bytes.Contains(acknowledged, []byte("public_brief")) {
		t.Fatal("public brief available before disclosure")
	}
	wrongFix := fix
	wrongFix.EvidenceDigest = Hash([]byte("edited repair report"))
	call(maintainer, "advanceDisclosure", wrongFix, "FIX_REPORT_BINDING_MISMATCH")
	maintainer.TxID, maintainer.Timestamp = "tx-fixed", "112"
	call(maintainer, "advanceDisclosure", fix, "")
	brief := "演示记录已修复并完成复扫"
	publish := DisclosureAdvance{ID: id, State: Disclosed, EvidenceDigest: Hash([]byte(brief)), PublicBrief: brief}
	call(maintainer, "advanceDisclosure", publish, "FORBIDDEN")
	wrongBrief := publish
	wrongBrief.PublicBrief = "替换说明"
	call(admin, "advanceDisclosure", wrongBrief, "PUBLIC_BRIEF_DIGEST_MISMATCH")
	admin.TxID, admin.Timestamp = "tx-publish", "113"
	published := call(admin, "advanceDisclosure", publish, "")
	admin.TxID = "tx-publish-repeat"
	if got := call(admin, "advanceDisclosure", publish, ""); !bytes.Equal(published, got) {
		t.Fatal("publish retry changed the record")
	}
	if got := call(Context{}, "getReport", Request{ID: originalReport.ReportID}, ""); !bytes.Equal(anchored, got) {
		t.Fatal("original audit anchor changed")
	}
	var result Disclosure
	if err := json.Unmarshal(call(Context{}, "getDisclosure", lookup, ""), &result); err != nil {
		t.Fatal(err)
	}
	if result.PublicBrief != brief || result.Report.ReportHash != originalReport.ReportHash || len(result.Events) != 4 {
		t.Fatalf("unexpected disclosure record: %+v", result)
	}
	txIDs := []string{"tx-registration", "tx-ack", "tx-fixed", "tx-publish"}
	roles := []string{"reporter", "maintainer", "maintainer", "disclosure_admin"}
	subjects := []string{reporter.Subject, maintainer.Subject, maintainer.Subject, admin.Subject}
	states := []string{Registered, Acknowledged, Fixed, Disclosed}
	timestamps := []string{"110", "111", "112", "113"}
	for i, event := range result.Events {
		if event.TxID != txIDs[i] || event.Role != roles[i] || event.Subject != subjects[i] ||
			event.State != states[i] || event.TxTimestamp != timestamps[i] {
			t.Fatalf("event %d: unexpected metadata %+v", i, event)
		}
	}
}
