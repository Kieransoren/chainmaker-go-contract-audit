package verification

import (
	"byns/audit/audit"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOptionalVerificationInputs(t *testing.T) {
	dir := t.TempDir()
	source := "package p\nfunc Read() int{return 1}\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	store := audit.Store{Root: t.TempDir()}
	r, err := audit.Run(context.Background(), store, audit.Request{Path: dir, Project: "verification", Mode: "audit", Model: audit.ModelConfig{Kind: "off"}})
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := store.Load(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := FilesDigest([]File{{Path: "main.go", Data: []byte(source)}})
	if err != nil || digest != r.SourceDigest {
		t.Fatal(err, digest)
	}
	base := audit.Verification{Status: "MATCH", Source: "NOT_PROVIDED", Rules: "NOT_PROVIDED"}
	cases := []struct {
		name                  string
		raw                   []byte
		base                  audit.Verification
		options               Options
		status, source, rules string
	}{
		{"legacy", raw, base, Options{}, "MATCH", "NOT_PROVIDED", "NOT_PROVIDED"},
		{"both", raw, base, Options{digest, true}, "MATCH", "MATCH", "MATCH"},
		{"source-only", raw, base, Options{SourceDigest: digest}, "MATCH", "MATCH", "NOT_PROVIDED"},
		{"rules-only", raw, base, Options{CurrentRules: true}, "MATCH", "NOT_PROVIDED", "MATCH"},
		{"different-source", raw, base, Options{strings.Repeat("a", 64), true}, "MISMATCH", "MISMATCH", "MATCH"},
	}
	older := r
	older.RulesetVersion = "0.3.2"
	cases = append(cases, struct {
		name                  string
		raw                   []byte
		base                  audit.Verification
		options               Options
		status, source, rules string
	}{"old-rules", audit.JSON(older), base, Options{digest, true}, "MISMATCH", "MATCH", "MISMATCH"})
	for _, status := range []string{"MISMATCH", "UNAVAILABLE", "DOMAIN_MISMATCH", "INVALID", "NOT_FOUND"} {
		b := base
		b.Status = status
		cases = append(cases, struct {
			name                  string
			raw                   []byte
			base                  audit.Verification
			options               Options
			status, source, rules string
		}{status, raw, b, Options{digest, true}, status, "NOT_CHECKED", "NOT_CHECKED"})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := Apply(tc.base, tc.raw, tc.options)
			if v.Status != tc.status || v.Source != tc.source || v.Rules != tc.rules || v.ReportIntegrity != tc.base.Status {
				t.Fatalf("%+v", v)
			}
		})
	}
	changed, err := FilesDigest([]File{{Path: "main.go", Data: []byte(source + " ")}})
	if err != nil || changed == digest {
		t.Fatal("one-byte change not detected", err)
	}
}
func TestVerificationFileBoundaries(t *testing.T) {
	cases := [][]File{
		{}, {{Path: "../main.go", Data: []byte("package p")}}, {{Path: "x\\main.go", Data: []byte("package p")}},
		{{Path: "main.go", Data: []byte("package p")}, {Path: "MAIN.go", Data: []byte("package p")}},
		{{Path: "main.go", Data: []byte("package p")}, {Path: "ignored.txt", Data: []byte("x")}},
		{{Path: "main.go", Data: []byte("package p")}, {Path: "vendor/hidden.go", Data: []byte("package p")}},
		{{Path: "main_test.go", Data: []byte("package p")}}, {{Path: "main.go", Data: []byte{255}}},
		{{Path: "main.go", Data: []byte(strings.Repeat(" ", audit.MaxBytes+1))}},
	}
	for i, files := range cases {
		if _, err := FilesDigest(files); err == nil {
			t.Fatalf("accepted invalid case%d", i)
		}
	}
}

func TestVerificationKeepsFullChecksumFilesWithinSeparateBudget(t *testing.T) {
	const header = "package p\n"
	files := []File{
		{Path: "main.go", Data: []byte(header + strings.Repeat(" ", audit.MaxBytes-len(header)))},
		{Path: "go.sum", Data: []byte(strings.Repeat(" ", audit.MaxChecksumBytes))},
	}
	digest, err := FilesDigest(files)
	if err != nil {
		t.Fatal(err)
	}
	files[1].Data[0] = '\n'
	changed, err := FilesDigest(files)
	if err != nil || changed == digest {
		t.Fatal("checksum file contents must be included in the source digest", err)
	}
	for _, extra := range []File{{Path: "extra.go", Data: []byte("package p\n")}, {Path: "sub/go.sum", Data: []byte("\n")}} {
		if _, err := FilesDigest(append(files, extra)); !errors.Is(err, ErrSourceLimit) {
			t.Fatalf("expected a size limit for %s: %v", extra.Path, err)
		}
	}
}
