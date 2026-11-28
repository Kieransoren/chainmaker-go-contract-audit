package web

import (
	"os"
	"path/filepath"
	"testing"

	"byns/audit/audit"
)

func TestProjectPickerStartsInProjectAndKeepsSelectedBytes(t *testing.T) {
	project := t.TempDir()
	examples := filepath.Join(project, "examples")
	root := filepath.Join(project, "demo-project", "outputs", "runs")
	for _, dir := range []string{examples, root} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	s := New(audit.Store{Root: root}, t.TempDir())
	s.ExamplesDir = examples
	id := audit.NewID()
	report, _ := s.Store.Dir(id)
	source := filepath.Join(report, "source")
	if err := os.MkdirAll(source, 0700); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ kind, reportID, want string }{
		{"source", id, examples}, {"source-dir", "", examples},
		{"report", id, report}, {"report", "", root},
		{"verify-dir", id, source},
	} {
		if got := s.pickerDirectory(row.kind, row.reportID); got != row.want {
			t.Fatalf("%s initial directory %q, want %q", row.kind, got, row.want)
		}
	}

	goFile := filepath.Join(source, "main.go")
	const code = "package p\r\n// 合成示例\r\n"
	if err := os.WriteFile(goFile, []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"source", "verify-dir"} {
		path := goFile
		if kind == "verify-dir" {
			path = source
		}
		files, err := readPickedFiles(kind, []string{path})
		if err != nil || len(files) != 1 || files[0].Path != "main.go" || string(files[0].Data) != code {
			t.Fatalf("%s: %v %+v", kind, err, files)
		}
	}
	if _, err := readPickedFiles("report", []string{goFile}); err == nil {
		t.Fatal("accepted a non-JSON report")
	}
}
