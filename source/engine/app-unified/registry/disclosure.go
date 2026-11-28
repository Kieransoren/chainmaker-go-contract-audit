package registry

import (
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

const (
	Registered   = "REGISTERED"
	Acknowledged = "ACKNOWLEDGED"
	Fixed        = "FIXED"
	Disclosed    = "DISCLOSED"
)

type Disclosure struct {
	ID            string            `json:"id"`
	Report        Anchor            `json:"report"`
	FindingDigest string            `json:"finding_digest"`
	Maintainer    string            `json:"maintainer"`
	Events        []DisclosureEvent `json:"events"`
	PublicBrief   string            `json:"public_brief,omitempty"`
}

type DisclosureEvent struct {
	State          string `json:"state"`
	Role           string `json:"role"`
	Subject        string `json:"subject"`
	TxID           string `json:"tx_id"`
	TxTimestamp    string `json:"tx_timestamp"`
	EvidenceDigest string `json:"evidence_digest"`
	FixReportID    string `json:"fix_report_id,omitempty"`
}

type DisclosureRegistration struct {
	ReportID      string `json:"report_id"`
	ReportDigest  string `json:"report_digest"`
	FindingDigest string `json:"finding_digest"`
	ReviewDigest  string `json:"review_digest"`
}

type DisclosureAdvance struct {
	ID             string `json:"id"`
	State          string `json:"state"`
	EvidenceDigest string `json:"evidence_digest"`
	FixReportID    string `json:"fix_report_id,omitempty"`
	PublicBrief    string `json:"public_brief,omitempty"`
}

func DisclosureID(reportID, findingDigest string) string {
	return Hash([]byte("disclosure/v1\x00" + reportID + "\x00" + findingDigest))
}

func (r Registry) handleDisclosure(ctx Context, method string, raw []byte) ([]byte, error) {
	if method == "getDisclosure" {
		var lookup struct {
			ID string `json:"id"`
		}
		if err := Decode(raw, &lookup); err != nil {
			return nil, err
		}
		record, err := r.disclosure(lookup.ID)
		if err != nil {
			return nil, err
		}
		return json.Marshal(record)
	}
	if !validWriteContext(ctx) {
		return nil, errors.New("CONTEXT_INVALID")
	}
	switch method {
	case "setDisclosureMaintainer":
		if err := r.admin(ctx); err != nil {
			return nil, err
		}
		var actor struct {
			Subject string `json:"subject"`
		}
		if err := Decode(raw, &actor); err != nil {
			return nil, err
		}
		if !hexLen(actor.Subject, 32) {
			return nil, errors.New("IDENTITY_INVALID")
		}
		return r.write("config", "disclosure-maintainer", actor.Subject)
	case "registerDisclosure":
		var q DisclosureRegistration
		if err := Decode(raw, &q); err != nil {
			return nil, err
		}
		return r.registerDisclosure(ctx, q)
	case "advanceDisclosure":
		var q DisclosureAdvance
		if err := Decode(raw, &q); err != nil {
			return nil, err
		}
		return r.advanceDisclosure(ctx, q)
	}
	return nil, errors.New("UNKNOWN_METHOD")
}

func (r Registry) disclosure(id string) (Disclosure, error) {
	var record Disclosure
	if !hexLen(id, 32) {
		return record, errors.New("INVALID_DISCLOSURE_ID")
	}
	err := r.read("disclosure", id, &record)
	return record, err
}

func (r Registry) registerDisclosure(ctx Context, q DisclosureRegistration) ([]byte, error) {
	if !hexLen(q.ReportID, 16) || !hexLen(q.ReportDigest, 32) || !hexLen(q.FindingDigest, 32) || !hexLen(q.ReviewDigest, 32) {
		return nil, errors.New("INVALID_DISCLOSURE_BINDING")
	}
	var anchor Anchor
	if err := r.read("report", q.ReportID, &anchor); err != nil {
		return nil, err
	}
	if anchor.Publisher != ctx.Subject {
		return nil, errors.New("FORBIDDEN")
	}
	if anchor.ReportHash != q.ReportDigest {
		return nil, errors.New("REPORT_DIGEST_MISMATCH")
	}
	id := DisclosureID(q.ReportID, q.FindingDigest)
	previous, err := r.KV.Get("disclosure", id)
	if err != nil {
		return nil, err
	}
	if len(previous) != 0 {
		var existing Disclosure
		if err := json.Unmarshal(previous, &existing); err != nil || len(existing.Events) == 0 {
			return nil, errors.New("CORRUPT_STATE")
		}
		if existing.Events[0].EvidenceDigest != q.ReviewDigest {
			return nil, errors.New("CONFLICT")
		}
		return previous, nil
	}
	var reporter Publisher
	if err = r.read("publisher", ctx.Subject, &reporter); err != nil || !reporter.Enabled {
		return nil, errors.New("FORBIDDEN")
	}
	var maintainer string
	if err = r.read("config", "disclosure-maintainer", &maintainer); err != nil {
		return nil, err
	}
	event := DisclosureEvent{State: Registered, Role: "reporter", Subject: ctx.Subject, TxID: ctx.TxID,
		TxTimestamp: ctx.Timestamp, EvidenceDigest: q.ReviewDigest}
	return r.write("disclosure", id, Disclosure{ID: id, Report: anchor, FindingDigest: q.FindingDigest,
		Maintainer: maintainer, Events: []DisclosureEvent{event}})
}

func (r Registry) advanceDisclosure(ctx Context, q DisclosureAdvance) ([]byte, error) {
	record, err := r.disclosure(q.ID)
	if err != nil {
		return nil, err
	}
	if !hexLen(q.EvidenceDigest, 32) {
		return nil, errors.New("INVALID_EVIDENCE_DIGEST")
	}
	index, role := 1, "maintainer"
	switch q.State {
	case Acknowledged, Fixed:
		if ctx.Subject != record.Maintainer {
			return nil, errors.New("FORBIDDEN")
		}
		if q.State == Fixed {
			index = 2
		}
	case Disclosed:
		if err := r.admin(ctx); err != nil {
			return nil, err
		}
		index, role = 3, "disclosure_admin"
	default:
		return nil, errors.New("INVALID_DISCLOSURE_STATE")
	}
	if (q.State != Disclosed && q.PublicBrief != "") || (q.State != Fixed && q.FixReportID != "") {
		return nil, errors.New("UNEXPECTED_STAGE_FIELDS")
	}
	if len(record.Events) > index {
		old := record.Events[index]
		if old.State != q.State || old.Subject != ctx.Subject || old.EvidenceDigest != q.EvidenceDigest ||
			old.FixReportID != q.FixReportID || (q.State == Disclosed && record.PublicBrief != q.PublicBrief) {
			return nil, errors.New("CONFLICT")
		}
		return json.Marshal(record)
	}
	if len(record.Events) != index {
		return nil, errors.New("INVALID_STAGE_ORDER")
	}
	if q.State == Fixed {
		if !hexLen(q.FixReportID, 16) || q.FixReportID == record.Report.ReportID {
			return nil, errors.New("INVALID_FIX_REPORT")
		}
		var fix Anchor
		if err = r.read("report", q.FixReportID, &fix); err != nil {
			return nil, err
		}
		if fix.Parent != record.Report.ReportID || fix.SourceDigest == record.Report.SourceDigest || fix.ReportHash != q.EvidenceDigest {
			return nil, errors.New("FIX_REPORT_BINDING_MISMATCH")
		}
	}
	if q.State == Disclosed {
		if len(q.PublicBrief) > 1024 || strings.TrimSpace(q.PublicBrief) == "" || !utf8.ValidString(q.PublicBrief) ||
			Hash([]byte(q.PublicBrief)) != q.EvidenceDigest {
			return nil, errors.New("PUBLIC_BRIEF_DIGEST_MISMATCH")
		}
		record.PublicBrief = q.PublicBrief
	}
	record.Events = append(record.Events, DisclosureEvent{State: q.State, Role: role, Subject: ctx.Subject, TxID: ctx.TxID,
		TxTimestamp: ctx.Timestamp, EvidenceDigest: q.EvidenceDigest, FixReportID: q.FixReportID})
	return r.write("disclosure", record.ID, record)
}
