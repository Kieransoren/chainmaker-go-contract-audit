package disclosure

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"byns/audit/audit"
	"byns/audit/registry"
)

func TestLocalTimelineRejectsBusyAndUnreadableLedger(t *testing.T) {
	ledger := LocalLedger{Root: t.TempDir()}
	anchor := registry.Anchor{ReportID: strings.Repeat("a", 32), ReportHash: strings.Repeat("b", 64)}
	finding := audit.Finding{ID: "candidate"}
	digest := strings.Repeat("c", 64)
	id := registry.DisclosureID(anchor.ReportID, digest)
	path := filepath.Join(ledger.Root, id+".json")
	lock := path + ".lock"
	if err := os.WriteFile(lock, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.Register(anchor, finding, digest, "first note"); !errors.Is(err, ErrLocalBusy) {
		t.Fatalf("expected a busy record: %v", err)
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	saved, err := ledger.Register(anchor, finding, digest, "first note")
	if err != nil || saved.ID != id || saved.State != registry.Registered {
		t.Fatalf("expected a registration after lock release: %v", err)
	}
	for _, broken := range []string{"{invalid", strings.Repeat(" ", 33*1024)} {
		if err := os.WriteFile(path, []byte(broken), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ledger.Register(anchor, finding, digest, "retry"); !errors.Is(err, ErrLocalInvalid) {
			t.Fatalf("expected invalid ledger: %v", err)
		}
		raw, err := os.ReadFile(path)
		if err != nil || string(raw) != broken {
			t.Fatalf("unreadable record was overwritten: %v", err)
		}
	}
}
