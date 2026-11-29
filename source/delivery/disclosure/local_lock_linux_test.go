package disclosure

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalWriteLockAllowsStaleFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json.lock")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	release, err := acquireLocalWriteLock(path)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := acquireLocalWriteLock(path); !errors.Is(err, ErrLocalBusy) {
		if other != nil {
			other()
		}
		t.Fatalf("second writer returned %v", err)
	}
	release()
	releaseAgain, err := acquireLocalWriteLock(path)
	if err != nil {
		t.Fatal(err)
	}
	releaseAgain()
}
