package disclosure

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"byns/audit/audit"
	"byns/audit/chainbridge"
	"byns/audit/registry"
)

type demoLedger struct {
	registry registry.Registry
}

func (*demoLedger) Name() string { return "offline-demo" }

func (d *demoLedger) LookupDisclosure(_ context.Context, id string) (registry.Disclosure, error) {
	raw, err := d.registry.Handle(registry.Context{}, "getDisclosure", audit.JSON(registry.Request{ID: id}))
	var record registry.Disclosure
	if err != nil {
		return record, err
	}
	err = registry.Decode(raw, &record)
	return record, err
}

func (*demoLedger) DisclosureEvidence(context.Context, string, registry.DisclosureEvent) (audit.ChainEvidence, error) {
	return audit.ChainEvidence{}, errors.New("OFFLINE_DEMO")
}

func (d *demoLedger) LookupRule(_ context.Context, id, version string) (chainbridge.RegistryIdentity, error) {
	var identity chainbridge.RegistryIdentity
	raw, err := d.registry.Handle(registry.Context{}, "getRuleSet", audit.JSON(registry.Request{ID: id, Version: version}))
	if err != nil {
		return identity, err
	}
	err = registry.Decode(raw, &identity.RuleSet)
	return identity, err
}

// Demo replays a fully synthetic disclosure through the actual registry state machine.
func Demo() (Reader, string, error) {
	state := registry.Registry{KV: registry.Memory{}}
	admin := registry.Hash([]byte("disclosure-demo-admin"))
	publisher := registry.Hash([]byte("disclosure-demo-reporter"))
	maintainer := registry.Hash([]byte("disclosure-demo-maintainer"))
	tick := 0
	contextFor := func(actor string) registry.Context {
		tick++
		return registry.Context{Subject: actor, TxID: fmt.Sprintf("demo-%02d", tick), Timestamp: strconv.Itoa(1800000000 + tick)}
	}
	if _, err := state.Init(contextFor(admin)); err != nil {
		return nil, "", err
	}
	rule := registry.Request{ID: "disclosure-demo", Version: "1", Digest: registry.Hash([]byte("demo rule")), EngineDigest: audit.EngineDigest()}
	report := registry.Anchor{ReportID: "10000000000000000000000000000000", ReportHash: registry.Hash([]byte("demo report")),
		SourceDigest: registry.Hash([]byte("demo input")), RulesetID: rule.ID, RulesetVersion: rule.Version,
		RuleDigest: rule.Digest, Schema: "1.0", AnalysisStatus: "PATTERN_SCAN_COMPLETE"}
	fix := report
	fix.ReportID, fix.Parent = "20000000000000000000000000000000", report.ReportID
	fix.ReportHash, fix.SourceDigest = registry.Hash([]byte("demo rescan")), registry.Hash([]byte("demo repaired input"))
	finding := registry.Hash([]byte("demo evidence commitment"))
	id := registry.DisclosureID(report.ReportID, finding)
	brief := "演示问题已确认修复，复扫结果与修复报告摘要一致。"
	steps := []struct {
		actor, method string
		request       interface{}
	}{
		{admin, "setDisclosureMaintainer", registry.Request{Subject: maintainer}},
		{admin, "setPublisher", registry.Request{Subject: publisher, Enabled: true}},
		{admin, "registerRuleSet", rule},
		{publisher, "anchorReport", registry.Request{Anchor: &report}},
		{publisher, "registerDisclosure", registry.DisclosureRegistration{ReportID: report.ReportID,
			ReportDigest: report.ReportHash, FindingDigest: finding, ReviewDigest: registry.Hash([]byte("demo review"))}},
		{maintainer, "advanceDisclosure", registry.DisclosureAdvance{ID: id, State: registry.Acknowledged,
			EvidenceDigest: registry.Hash([]byte("demo acknowledgment"))}},
		{publisher, "anchorReport", registry.Request{Anchor: &fix}},
		{maintainer, "advanceDisclosure", registry.DisclosureAdvance{ID: id, State: registry.Fixed,
			EvidenceDigest: fix.ReportHash, FixReportID: fix.ReportID}},
		{admin, "advanceDisclosure", registry.DisclosureAdvance{ID: id, State: registry.Disclosed,
			EvidenceDigest: registry.Hash([]byte(brief)), PublicBrief: brief}},
	}
	for _, step := range steps {
		if _, err := state.Handle(contextFor(step.actor), step.method, audit.JSON(step.request)); err != nil {
			return nil, "", err
		}
	}
	return &demoLedger{registry: state}, id, nil
}
