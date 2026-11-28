package chainbridge

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestTrustedProcessErrorsCannotTriggerWrites(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("WSL process adapter")
	}
	dir := t.TempDir()
	binary, config := filepath.Join(dir, "bridge"), filepath.Join(dir, "config.yml")
	if e := os.WriteFile(config, []byte("test only"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(binary, []byte("#!/bin/sh\necho NOT_FOUND >&2\nexit 4\n"), 0700); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"course_contract", "audit_../../other", "audit_bad contract"} {
		if _, e := New(binary, config, name); e == nil {
			t.Fatal("unsafe contract accepted", name)
		}
	}
	b, e := New(binary, config, "audit_byns_v01")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = b.Query(context.Background(), "test"); e == nil || e.Error() != "NOT_FOUND" {
		t.Fatal(e)
	}
	if e = os.WriteFile(binary, []byte("#!/bin/sh\necho 'NOT_FOUND plus transport failure' >&2\nexit 4\n"), 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = b.Query(context.Background(), "test"); e == nil || e.Error() == "NOT_FOUND" {
		t.Fatal("unknown transport failure treated as absence", e)
	}
}
