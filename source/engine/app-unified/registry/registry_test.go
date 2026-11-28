package registry

import (
	"encoding/json"
	"strings"
	"testing"
)

func payload(v interface{}) []byte { b, _ := json.Marshal(v); return b }
func TestAuthorizationVersionsAndImmutableHistory(t *testing.T) {
	m := Memory{}
	r := Registry{KV: m}
	admin := Context{strings.Repeat("a", 64), "tx-admin", "1"}
	publisher := Context{strings.Repeat("b", 64), "tx-pub", "2"}
	outsider := Context{strings.Repeat("c", 64), "tx-out", "3"}
	if _, e := r.Init(admin); e != nil {
		t.Fatal(e)
	}
	if _, e := r.Init(outsider); e == nil {
		t.Fatal("reinitialized")
	}
	call := func(c Context, method string, q Request) error { _, e := r.Handle(c, method, payload(q)); return e }
	if e := call(outsider, "setPublisher", Request{Subject: outsider.Subject, Enabled: true}); e == nil {
		t.Fatal("unauthorized privilege escalation")
	}
	if e := call(admin, "setPublisher", Request{Subject: publisher.Subject, Enabled: true}); e != nil {
		t.Fatal(e)
	}
	q := Request{ID: "go", Version: "1.0", Digest: strings.Repeat("d", 64), EngineDigest: strings.Repeat("e", 64)}
	if e := call(outsider, "registerRuleSet", q); e == nil {
		t.Fatal("unauthorized rules")
	}
	if e := call(admin, "registerRuleSet", q); e != nil {
		t.Fatal(e)
	}
	if e := call(admin, "registerRuleSet", q); e != nil {
		t.Fatal("idempotency", e)
	}
	conflict := q
	conflict.Digest = strings.Repeat("f", 64)
	if e := call(admin, "registerRuleSet", conflict); e == nil {
		t.Fatal("rules overwritten")
	}
	a := Anchor{ReportID: strings.Repeat("1", 32), ReportHash: strings.Repeat("2", 64), SourceDigest: strings.Repeat("3", 64), RulesetID: "go", RulesetVersion: "1.0", RuleDigest: q.Digest, Schema: "1.0", AnalysisStatus: "PATTERN_SCAN_COMPLETE", Publisher: admin.Subject}
	if e := call(outsider, "anchorReport", Request{Anchor: &a}); e == nil {
		t.Fatal("unauthorized publish")
	}
	if e := call(publisher, "anchorReport", Request{Anchor: &a}); e != nil {
		t.Fatal(e)
	}
	b, _ := r.Handle(Context{}, "getReport", payload(Request{ID: a.ReportID}))
	var saved Anchor
	json.Unmarshal(b, &saved)
	if saved.Publisher != publisher.Subject || saved.TxID != publisher.TxID {
		t.Fatal("JSON identity trusted")
	}
	if e := call(admin, "setRuleSetStatus", Request{ID: "go", Version: "1.0", Active: false}); e != nil {
		t.Fatal(e)
	}
	if e := call(publisher, "anchorReport", Request{Anchor: &a}); e != nil {
		t.Fatal("historical idempotency failed", e)
	}
	a.ReportID = strings.Repeat("4", 32)
	if e := call(publisher, "anchorReport", Request{Anchor: &a}); e == nil {
		t.Fatal("inactive rules accepted")
	}
	a.ReportID = saved.ReportID
	a.ReportHash = strings.Repeat("5", 64)
	if e := call(publisher, "anchorReport", Request{Anchor: &a}); e == nil {
		t.Fatal("historical report overwritten")
	}
}
