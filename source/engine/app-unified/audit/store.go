package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type Store struct{ Root string }

func (s Store) Dir(id string) (string, error) {
	if !ValidID(id) {
		return "", fmt.Errorf("invalid report ID")
	}
	return filepath.Join(s.Root, id), nil
}
func AtomicWrite(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".pending-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(name, path)
}
func (s Store) Save(r Report, source Snapshot) error {
	if err := validateReportEffectScopes(source, r); err != nil {
		return err
	}
	d, err := s.Dir(r.ID)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(s.Root, 0700); err != nil {
		return err
	}
	if err = os.Mkdir(d, 0700); err != nil {
		return fmt.Errorf("unique report directory: %w", err)
	}
	for _, f := range source.Manifest.Files {
		if !SafeRelative(f.Path) {
			return fmt.Errorf("invalid snapshot path")
		}
		if err = AtomicWrite(filepath.Join(d, "source", filepath.FromSlash(f.Path)), f.Data); err != nil {
			return err
		}
	}
	if err = AtomicWrite(filepath.Join(d, "manifest.json"), JSON(source.Manifest)); err != nil {
		return err
	}
	if err = AtomicWrite(filepath.Join(d, "report.md"), []byte(Markdown(r))); err != nil {
		return err
	}
	// Commit marker: a report is discoverable only after complete immutable JSON is written.
	return AtomicWrite(filepath.Join(d, "report.json"), JSON(r))
}
func (s Store) Load(id string) (Report, []byte, error) {
	var r Report
	d, err := s.Dir(id)
	if err != nil {
		return r, nil, err
	}
	b, err := os.ReadFile(filepath.Join(d, "report.json"))
	if err != nil {
		return r, nil, err
	}
	if err = DecodeReport(b, &r); err != nil {
		return r, nil, err
	}
	if r.ID != id {
		return r, nil, fmt.Errorf("report ID mismatch")
	}
	currentAudit := r.Mode == "audit" && usesSecurityPathProjection(r.RulesetVersion)
	if currentAudit || r.Quality != nil && (len(r.Quality.ScopedSecurityReviews) > 0 || len(r.Quality.DiscoveryPackets) > 0 || len(r.Quality.Packages) > 0 || r.Quality.EffectScopePolicy != "" || len(r.Quality.EffectScopes) > 0 || hasLocalStringReportProofs(r.Quality) || hasReplayPreconditionsBindings(r.Quality)) {
		source, err := s.Source(id)
		if err != nil {
			return r, nil, err
		}
		if err := validateReportEffectScopes(source, r); err != nil {
			return r, nil, err
		}
	}
	return r, b, nil
}
func DecodeReport(b []byte, r *Report) error {
	if len(b) > 2*1024*1024 {
		return fmt.Errorf("report too large")
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(r); err != nil {
		return err
	}
	var extra interface{}
	if dec.Decode(&extra) != io.EOF {
		return fmt.Errorf("trailing data")
	}
	if !ValidID(r.ID) || r.Schema != SchemaVersion || !DigestOK(r.SourceDigest) || !DigestOK(r.RuleDigest) || Hash(JSON(r.Manifest)) != r.SourceDigest {
		return fmt.Errorf("invalid report schema or manifest digest")
	}
	return nil
}
func (s Store) List() ([]Report, error) {
	entries, err := os.ReadDir(s.Root)
	if os.IsNotExist(err) {
		return []Report{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []Report{}
	for _, e := range entries {
		if e.IsDir() && ValidID(e.Name()) {
			r, _, err := s.Load(e.Name())
			if err != nil {
				// Load may also fail because a committed report's source is missing.
				// Skip only when the final JSON commit marker itself is absent.
				if os.IsNotExist(err) {
					if _, statErr := os.Lstat(filepath.Join(s.Root, e.Name(), "report.json")); os.IsNotExist(statErr) {
						continue
					}
				}
				// Never turn a committed but unreadable/invalid report into an empty list.
				// Keep diagnostics content-free; source/model bytes may be private.
				return nil, fmt.Errorf("stored report %s invalid or unreadable", e.Name())
			}
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GeneratedAt > out[j].GeneratedAt })
	return out, nil
}
func (s Store) Source(id string) (Snapshot, error) {
	d, err := s.Dir(id)
	if err != nil {
		return Snapshot{}, err
	}
	return SnapshotDir(filepath.Join(d, "source"))
}
func (s Store) Review(id, finding, decision, reason string) (Report, error) {
	old, _, err := s.Load(id)
	if err != nil {
		return Report{}, err
	}
	if decision != "CONFIRMED" && decision != "DISMISSED" {
		return Report{}, fmt.Errorf("invalid review decision")
	}
	if strings.TrimSpace(reason) == "" || len(reason) > 2000 {
		return Report{}, fmt.Errorf("review reason required (max 2000 bytes)")
	}
	source, err := s.Source(id)
	if err != nil {
		return Report{}, err
	}
	if source.Digest != old.SourceDigest {
		return Report{}, fmt.Errorf("snapshot changed")
	}
	found := false
	for i := range old.Findings {
		if old.Findings[i].ID == finding {
			old.Findings[i].Review = decision
			found = true
		}
	}
	if !found {
		return Report{}, fmt.Errorf("finding not found")
	}
	old.Supersedes = id
	old.ID = NewID()
	old.Revision++
	old.GeneratedAt = Now()
	old.Reviews = append(old.Reviews, Review{finding, decision, reason, Now()})
	SetAlerts(&old)
	return old, s.Save(old, source)
}

type Budget struct {
	Requests    int     `json:"requests"`
	Reserved    float64 `json:"reserved_cny"`
	ReservedUSD float64 `json:"reserved_usd,omitempty"`
}

// Reserve conservatively retains the ceiling for failed or unknown usage; no secret/source is logged.
func (s Store) Reserve(c ModelConfig) error {
	if !c.AllowLive {
		return fmt.Errorf("LIVE_NOT_AUTHORIZED")
	}
	if math.IsNaN(c.InputPrice) || math.IsInf(c.InputPrice, 0) || math.IsNaN(c.OutputPrice) || math.IsInf(c.OutputPrice, 0) || c.InputPrice < 0 || c.OutputPrice < 0 || c.PriceSource == "" {
		return fmt.Errorf("explicit finite price snapshot required (zero allowed for a verified free endpoint)")
	}
	if math.IsNaN(c.InputPriceUSD) || math.IsInf(c.InputPriceUSD, 0) || math.IsNaN(c.OutputPriceUSD) || math.IsInf(c.OutputPriceUSD, 0) || c.InputPriceUSD < 0 || c.OutputPriceUSD < 0 {
		return fmt.Errorf("explicit finite USD price required")
	}
	if err := os.MkdirAll(s.Root, 0700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(s.Root, "budget.lock"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("budget busy; inspect stale lock after crash")
	}
	lock.Close()
	defer os.Remove(filepath.Join(s.Root, "budget.lock"))
	var b Budget
	raw, err := os.ReadFile(filepath.Join(s.Root, "budget.json"))
	if err == nil {
		if json.Unmarshal(raw, &b) != nil {
			return fmt.Errorf("invalid budget ledger")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	// Reserve an input token upper bound above the enforced byte budget and
	// the request envelope. Keep the original reserve for ordinary requests.
	inputCeiling := 60000.0
	if c.InputByteLimit > qualityInputByteLimit {
		inputCeiling = float64(c.InputByteLimit + 12000)
	}
	ceiling := (inputCeiling*c.InputPrice + 2500*c.OutputPrice) / 1e6
	usdCeiling := (inputCeiling*c.InputPriceUSD + 2500*c.OutputPriceUSD) / 1e6
	if b.Requests >= 300 || b.Reserved+ceiling > 50 || b.ReservedUSD+usdCeiling > 1 {
		return fmt.Errorf("soft budget/request limit reached; no request sent")
	}
	b.Requests++
	b.Reserved += ceiling
	b.ReservedUSD += usdCeiling
	return AtomicWrite(filepath.Join(s.Root, "budget.json"), JSON(b))
}
