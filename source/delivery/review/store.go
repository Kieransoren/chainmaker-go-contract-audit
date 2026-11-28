package review

import (
	"byns/audit/audit"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var recordName = regexp.MustCompile(`^content-review-([0-9]{6})-([a-f0-9]{64})\.json$`)

func validActor(s string) bool { return s == "LOCAL_OPERATOR" || s == "DEVELOPMENT_ASSISTANT" }
func validate(q Request, state State) (string, error) {
	if q.Version != Version || q.CatalogVersion != CatalogVersion || q.ReportID != state.ReportID || q.ReportSHA != state.ReportSHA || q.SourceDigest != state.SourceDigest {
		return "", fmt.Errorf("CONTENT_REVIEW_BINDING_MISMATCH")
	}
	if !validActor(q.Actor) || strings.TrimSpace(q.Notes) == "" || len(q.Notes) > 2000 || len(q.Fields) != len(state.Fields) || len(q.Fields) > 2000 {
		return "", fmt.Errorf("CONTENT_REVIEW_SCOPE_OR_ACTOR_INVALID")
	}
	expected := map[string]string{}
	for _, f := range state.Fields {
		expected[f.Path] = f.TextSHA
	}
	seen := map[string]bool{}
	status := "LIMITED_ACCEPT"
	for _, f := range q.Fields {
		if seen[f.Path] || expected[f.Path] == "" || expected[f.Path] != f.TextSHA || strings.TrimSpace(f.Notes) == "" || len(f.Notes) > 2000 {
			return "", fmt.Errorf("CONTENT_REVIEW_FIELD_BINDING_INVALID")
		}
		seen[f.Path] = true
		switch f.Decision {
		case "SUPPORTED_WITH_LIMITS":
		case "REVISE":
			status = "REVISE"
		case "UNRESOLVED":
			if status != "REVISE" {
				status = "UNRESOLVED"
			}
		default:
			return "", fmt.Errorf("CONTENT_REVIEW_DECISION_INVALID")
		}
	}
	if len(q.Fields) == 0 {
		status = "NO_REVIEWABLE_CONTENT"
	}
	return status, nil
}
func boundSource(store audit.Store, r audit.Report) error {
	s, e := store.Source(r.ID)
	if e != nil || s.Digest != r.SourceDigest || string(audit.JSON(s.Manifest)) != string(audit.JSON(r.Manifest)) {
		return fmt.Errorf("CONTENT_REVIEW_SOURCE_CHANGED")
	}
	return nil
}
func load(store audit.Store, id string) (audit.Report, []byte, string, error) {
	var r audit.Report
	dir, e := store.Dir(id)
	if e != nil {
		return r, nil, "", e
	}
	raw, e := readLimited(dir, "report.json", 2*1024*1024)
	if e != nil {
		return r, nil, dir, e
	}
	if e = audit.DecodeReport(raw, &r); e != nil {
		return r, nil, dir, e
	}
	if r.ID != id {
		return r, nil, dir, fmt.Errorf("CONTENT_REVIEW_REPORT_ID_MISMATCH")
	}
	return r, raw, dir, nil
}

func Inspect(store audit.Store, id string) (State, error) {
	var state State
	r, raw, dir, e := load(store, id)
	if e != nil {
		return state, e
	}
	state = State{ReportID: id, ReportSHA: audit.Hash(raw), SourceDigest: r.SourceDigest, Status: "NOT_REVIEWED", Fields: Catalog(r), Scope: Scope}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return state, e
	}
	names := []string{}
	for _, entry := range entries {
		if recordName.MatchString(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	if len(names) > MaxRecords {
		return state, fmt.Errorf("CONTENT_REVIEW_HISTORY_LIMIT")
	}
	if len(names) == 0 {
		return state, nil
	}
	if e = boundSource(store, r); e != nil {
		return state, e
	}
	previousID, previousSHA := "", ""
	for i, name := range names {
		m := recordName.FindStringSubmatch(name)
		sequence, _ := strconv.Atoi(m[1])
		if sequence != i+1 {
			return state, fmt.Errorf("CONTENT_REVIEW_SEQUENCE_INVALID")
		}
		body, e := readFile(dir, name)
		if e != nil {
			return state, e
		}
		var record Record
		if e = JSON(body, &record); e != nil {
			return state, e
		}
		status, e := validate(record.Request, state)
		if e != nil || audit.Hash(body) != m[2] || !audit.ValidID(record.ReviewID) || record.Sequence != sequence || record.BaseReviewID != previousID || record.PreviousSHA != previousSHA || record.At == "" || record.Status != status || record.Scope != Scope {
			return state, fmt.Errorf("CONTENT_REVIEW_RECORD_INVALID")
		}
		previousID, previousSHA = record.ReviewID, audit.Hash(body)
		recordCopy := record
		state.Record = &recordCopy
		state.RecordSHA = previousSHA
		state.Status = status
	}
	return state, nil
}
func Template(store audit.Store, id, actor string) (Request, error) {
	state, e := Inspect(store, id)
	if e != nil {
		return Request{}, e
	}
	r, raw, _, e := load(store, id)
	if e != nil {
		return Request{}, e
	}
	if audit.Hash(raw) != state.ReportSHA {
		return Request{}, fmt.Errorf("CONTENT_REVIEW_REPORT_CHANGED")
	}
	if e = boundSource(store, r); e != nil {
		return Request{}, e
	}
	if !validActor(actor) {
		return Request{}, fmt.Errorf("CONTENT_REVIEW_ACTOR_REQUIRED")
	}
	q := Request{Version: Version, CatalogVersion: CatalogVersion, ReportID: id, ReportSHA: state.ReportSHA, SourceDigest: state.SourceDigest, Actor: actor, Notes: "待逐项对照源码，尚未完成内容复核", Fields: []Assessment{}}
	if state.Record != nil {
		q.BaseReviewID = state.Record.ReviewID
	}
	for _, f := range state.Fields {
		q.Fields = append(q.Fields, Assessment{f.Path, f.TextSHA, "UNRESOLVED", "待逐项对照源码、条件与建议"})
	}
	return q, nil
}
func Write(store audit.Store, id string, q Request) (State, error) {
	dir, e := store.Dir(id)
	if e != nil || regularDir(dir) != nil {
		return State{}, fmt.Errorf("CONTENT_REVIEW_UNSAFE_DIRECTORY")
	}
	lockPath := filepath.Join(dir, ".content-review.lock")
	lock, e := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return State{}, fmt.Errorf("CONTENT_REVIEW_BUSY_INSPECT_BEFORE_RETRY")
	}
	lock.Close()
	defer os.Remove(lockPath)
	state, e := Inspect(store, id)
	if e != nil {
		return State{}, e
	}
	r, raw, _, e := load(store, id)
	if e != nil {
		return State{}, e
	}
	if audit.Hash(raw) != state.ReportSHA {
		return State{}, fmt.Errorf("CONTENT_REVIEW_REPORT_CHANGED")
	}
	if e = boundSource(store, r); e != nil {
		return State{}, e
	}
	status, e := validate(q, state)
	if e != nil {
		return State{}, e
	}
	sequence := 1
	previousID := ""
	if state.Record != nil {
		previousID = state.Record.ReviewID
		sequence = state.Record.Sequence + 1
	}
	if q.BaseReviewID != previousID {
		return State{}, fmt.Errorf("CONTENT_REVIEW_STALE_BASE")
	}
	if sequence > MaxRecords {
		return State{}, fmt.Errorf("CONTENT_REVIEW_HISTORY_LIMIT")
	}
	fields := append([]Assessment(nil), q.Fields...)
	sort.Slice(fields, func(i, j int) bool { return fields[i].Path < fields[j].Path })
	q.Fields = fields
	record := Record{Request: q, ReviewID: audit.NewID(), Sequence: sequence, PreviousSHA: state.RecordSHA, At: audit.Now(), Status: status, Scope: Scope}
	body := audit.JSON(record)
	if len(body) > Limit {
		return State{}, fmt.Errorf("CONTENT_REVIEW_RECORD_SIZE_LIMIT")
	}
	if e = writeOnce(dir, fmt.Sprintf("content-review-%06d-%s.json", sequence, audit.Hash(body)), body); e != nil {
		return State{}, e
	}
	// The immutable raw report, its risk states and model usage are untouched.
	return Inspect(store, id)
}
