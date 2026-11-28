package disclosure

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"byns/audit/audit"
	"byns/audit/registry"
	"byns/delivery/review"
)

const LocalBackend = "local-disclosure"

const (
	LocalReporter   = "reporter"
	LocalMaintainer = "maintainer"
	LocalAdmin      = "disclosure_admin"
)

var (
	ErrLocalInvalid     = errors.New("LOCAL_DISCLOSURE_INVALID")
	ErrLocalBusy        = errors.New("LOCAL_DISCLOSURE_BUSY")
	ErrLocalStale       = errors.New("LOCAL_DISCLOSURE_STALE")
	ErrLocalDone        = errors.New("LOCAL_DISCLOSURE_COMPLETE")
	ErrLocalFixRequired = errors.New("LOCAL_DISCLOSURE_FIX_REQUIRED")
	ErrLocalFixInvalid  = errors.New("LOCAL_DISCLOSURE_FIX_INVALID")
)

var localStages = [...]string{registry.Registered, registry.Acknowledged, registry.Fixed, registry.Disclosed}

type LocalEvent struct {
	State string          `json:"state"`
	At    string          `json:"recorded_at"`
	Note  string          `json:"note"`
	Role  string          `json:"role,omitempty"`
	Fix   *LocalFixReport `json:"fix_report,omitempty"`
}

type LocalFixReport struct {
	ID           string `json:"report_id"`
	Hash         string `json:"report_hash"`
	SourceDigest string `json:"source_digest"`
}

func (f LocalFixReport) valid(original registry.Anchor) bool {
	return audit.ValidID(f.ID) && f.ID != original.ReportID && ValidID(f.Hash) &&
		ValidID(f.SourceDigest) && f.SourceDigest != original.SourceDigest
}

func LocalStageRole(stage string) string {
	switch stage {
	case registry.Registered:
		return LocalReporter
	case registry.Acknowledged, registry.Fixed:
		return LocalMaintainer
	case registry.Disclosed:
		return LocalAdmin
	default:
		return ""
	}
}

func LocalNextRole(state string) string {
	for i, stage := range localStages[:len(localStages)-1] {
		if stage == state {
			return LocalStageRole(localStages[i+1])
		}
	}
	return ""
}

type LocalTimeline struct {
	Backend       string          `json:"backend"`
	ID            string          `json:"id"`
	State         string          `json:"state"`
	Report        registry.Anchor `json:"report"`
	FindingID     string          `json:"finding_id"`
	FindingDigest string          `json:"finding_digest"`
	Category      string          `json:"category"`
	Title         string          `json:"title"`
	Origin        string          `json:"origin"`
	Events        []LocalEvent    `json:"events"`
}

type LocalLedger struct{ Root string }

func (m LocalLedger) Read(id string) (LocalTimeline, error) {
	var timeline LocalTimeline
	if !ValidID(id) {
		return timeline, ErrLocalInvalid
	}
	path := filepath.Join(m.Root, id+".json")
	info, err := os.Lstat(path)
	if err != nil {
		return timeline, err
	}
	if !info.Mode().IsRegular() || info.Size() > 32*1024 {
		return timeline, ErrLocalInvalid
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return timeline, err
	}
	if review.JSON(raw, &timeline) != nil || timeline.ID != id ||
		timeline.Backend != LocalBackend || !audit.ValidID(timeline.Report.ReportID) ||
		!ValidID(timeline.Report.ReportHash) || timeline.FindingID == "" ||
		!ValidID(timeline.FindingDigest) || registry.DisclosureID(timeline.Report.ReportID, timeline.FindingDigest) != id ||
		len(timeline.Events) == 0 || len(timeline.Events) > len(localStages) ||
		timeline.State != localStages[len(timeline.Events)-1] {
		return LocalTimeline{}, ErrLocalInvalid
	}
	for index, row := range timeline.Events {
		if _, err := time.Parse(time.RFC3339Nano, row.At); err != nil ||
			row.State != localStages[index] || !localNote(row.Note) ||
			(row.Role != "" && row.Role != LocalStageRole(row.State)) ||
			(row.Fix != nil && (row.State != registry.Fixed || !row.Fix.valid(timeline.Report))) {
			return LocalTimeline{}, ErrLocalInvalid
		}
	}
	return timeline, nil
}

func (m LocalLedger) List() ([]LocalTimeline, error) {
	entries, err := os.ReadDir(m.Root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var timelines []LocalTimeline
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") || !entry.Type().IsRegular() {
			continue
		}
		if row, err := m.Read(strings.TrimSuffix(entry.Name(), ".json")); err == nil {
			timelines = append(timelines, row)
		}
	}
	return timelines, nil
}

func localNote(note string) bool {
	return strings.TrimSpace(note) != "" && len(note) <= 2000
}

func (m LocalLedger) Register(anchor registry.Anchor, f audit.Finding, digest, note string) (LocalTimeline, error) {
	if !audit.ValidID(anchor.ReportID) || !ValidID(anchor.ReportHash) || !ValidID(digest) || f.ID == "" || !localNote(note) {
		return LocalTimeline{}, ErrLocalInvalid
	}
	id := registry.DisclosureID(anchor.ReportID, digest)
	return m.write(id, func(timeline LocalTimeline, err error) (LocalTimeline, bool, error) {
		if err == nil {
			if timeline.Report != anchor || timeline.FindingID != f.ID {
				return LocalTimeline{}, false, ErrLocalInvalid
			}
			return timeline, false, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return LocalTimeline{}, false, err
		}
		timeline = LocalTimeline{
			Backend: LocalBackend, ID: id, State: registry.Registered, Report: anchor,
			FindingID: f.ID, FindingDigest: digest, Category: f.Category, Title: f.Title, Origin: f.Origin,
			Events: []LocalEvent{{State: registry.Registered, At: audit.Now(), Note: strings.TrimSpace(note), Role: LocalReporter}},
		}
		return timeline, true, nil
	})
}

func (m LocalLedger) Advance(id, expected, note string, fix *LocalFixReport) (LocalTimeline, error) {
	if !ValidID(id) || !localNote(note) {
		return LocalTimeline{}, ErrLocalInvalid
	}
	return m.write(id, func(timeline LocalTimeline, err error) (LocalTimeline, bool, error) {
		if err != nil {
			return LocalTimeline{}, false, err
		}
		if timeline.State != expected {
			return LocalTimeline{}, false, ErrLocalStale
		}
		if len(timeline.Events) >= len(localStages) {
			return LocalTimeline{}, false, ErrLocalDone
		}
		if timeline.State == registry.Acknowledged {
			if fix == nil {
				return LocalTimeline{}, false, ErrLocalFixRequired
			}
			if !fix.valid(timeline.Report) {
				return LocalTimeline{}, false, ErrLocalFixInvalid
			}
		} else if fix != nil {
			return LocalTimeline{}, false, ErrLocalFixInvalid
		}
		timeline.State = localStages[len(timeline.Events)]
		timeline.Events = append(timeline.Events, LocalEvent{
			State: timeline.State, At: audit.Now(), Note: strings.TrimSpace(note), Role: LocalStageRole(timeline.State),
			Fix: fix,
		})
		return timeline, true, nil
	})
}

func (m LocalLedger) write(id string, update func(LocalTimeline, error) (LocalTimeline, bool, error)) (LocalTimeline, error) {
	if err := os.MkdirAll(m.Root, 0700); err != nil {
		return LocalTimeline{}, err
	}
	path := filepath.Join(m.Root, id+".json")
	lock := path + ".lock"
	f, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return LocalTimeline{}, ErrLocalBusy
	}
	if err != nil {
		return LocalTimeline{}, err
	}
	defer os.Remove(lock)
	if err := f.Close(); err != nil {
		return LocalTimeline{}, err
	}
	timeline, changed, err := update(m.Read(id))
	if err != nil || !changed {
		return timeline, err
	}
	return timeline, audit.AtomicWrite(path, audit.JSON(timeline))
}
