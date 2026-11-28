package audit

import (
	"os"
	"testing"
)

func archivedFixturePath(t *testing.T, variable string) string {
	t.Helper()
	path := os.Getenv(variable)
	if path == "" {
		t.Skip("archived experiment requires " + variable)
	}
	return path
}
