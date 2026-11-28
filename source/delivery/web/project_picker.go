package web

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"byns/audit/audit"
)

type pickerFile struct {
	Path string `json:"path"`
	Data []byte `json:"data_base64"`
}

type filePick struct {
	ID    string       `json:"id"`
	State string       `json:"state"`
	Files []pickerFile `json:"files,omitempty"`
	Code  string       `json:"error,omitempty"`
}

type projectFilePicker struct {
	mu     sync.Mutex
	job    filePick
	cancel context.CancelFunc
	open   func(context.Context, string, pickerSpec) ([]string, error)
}

func (s *Server) EnableProjectFilePicker() {
	if backend := nativePickerBackend(); backend != "" {
		s.projectPicker = &projectFilePicker{open: func(ctx context.Context, directory string, spec pickerSpec) ([]string, error) {
			return openNativePick(ctx, backend, directory, spec)
		}}
	}
}

func existingDirectory(paths ...string) string {
	for _, path := range paths {
		if path != "" {
			if info, err := os.Stat(path); err == nil && info.IsDir() {
				return path
			}
		}
	}
	return "."
}

func (s *Server) pickerDirectory(kind, id string) string {
	projectDir := filepath.Dir(filepath.Dir(s.Store.Root))
	if s.ExamplesDir != "" {
		projectDir = filepath.Dir(s.ExamplesDir)
	}
	reportDir, _ := s.Store.Dir(id)
	switch kind {
	case "report":
		return existingDirectory(reportDir, s.Store.Root, projectDir)
	case "verify-dir":
		if reportDir != "" {
			return existingDirectory(filepath.Join(reportDir, "source"), s.ExamplesDir, projectDir)
		}
	}
	return existingDirectory(s.ExamplesDir, projectDir)
}

func (s *Server) localFilePicker(w http.ResponseWriter, r *http.Request) {
	picker := s.projectPicker
	if picker == nil {
		failure(w, http.StatusNotFound, "FILE_PICKER_UNAVAILABLE")
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodDelete:
		picker.mu.Lock()
		job := picker.job
		if job.ID == "" || job.ID != r.URL.Query().Get("job") {
			picker.mu.Unlock()
			failure(w, http.StatusNotFound, "FILE_PICKER_JOB_NOT_FOUND")
			return
		}
		if r.Method == http.MethodDelete && job.State == "SELECTING" {
			picker.cancel()
			job.State = "CANCELLED"
			picker.job, picker.cancel = job, nil
		}
		picker.mu.Unlock()
		send(w, http.StatusOK, job)
	case http.MethodPost:
		var q struct {
			Kind     string `json:"kind"`
			ReportID string `json:"report_id,omitempty"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		if decode(r, &q) != nil || (q.ReportID != "" && !audit.ValidID(q.ReportID)) {
			failure(w, http.StatusBadRequest, "INVALID_FILE_PICKER_REQUEST")
			return
		}
		spec, valid := pickerSpecs[q.Kind]
		if !valid || q.Kind == "model" {
			failure(w, http.StatusBadRequest, "INVALID_FILE_PICKER_REQUEST")
			return
		}
		directory := s.pickerDirectory(q.Kind, q.ReportID)
		picker.mu.Lock()
		if picker.job.State == "SELECTING" {
			id := picker.job.ID
			picker.mu.Unlock()
			send(w, http.StatusConflict, map[string]string{"error": "FILE_PICKER_BUSY", "job": id})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		job := filePick{ID: audit.NewID(), State: "SELECTING"}
		picker.job, picker.cancel = job, cancel
		picker.mu.Unlock()
		send(w, http.StatusAccepted, job)
		go func() {
			defer cancel()
			finished := filePick{ID: job.ID}
			paths, err := picker.open(ctx, directory, spec)
			switch {
			case errors.Is(ctx.Err(), context.DeadlineExceeded):
				finished.State, finished.Code = "FAILED", "FILE_PICKER_TIMEOUT"
			case errors.Is(ctx.Err(), context.Canceled):
				finished.State = "CANCELLED"
			case err != nil:
				finished.State, finished.Code = "FAILED", "FILE_PICKER_FAILED"
			case len(paths) == 0:
				finished.State = "CANCELLED"
			default:
				finished.Files, err = readPickedFiles(q.Kind, paths)
				if err != nil {
					finished.State, finished.Code = "FAILED", "SELECTED_FILES_INVALID"
				} else {
					finished.State = "READY"
				}
			}
			picker.mu.Lock()
			if picker.job.ID == job.ID && picker.job.State == "SELECTING" {
				picker.job, picker.cancel = finished, nil
			}
			picker.mu.Unlock()
		}()
	}
}

// Only consume paths returned by the local dialog. The request never names a path.
func readPickedFiles(kind string, paths []string) ([]pickerFile, error) {
	if len(paths) == 0 || len(paths) > 256 || (kind != "source" && len(paths) != 1) {
		return nil, errors.New("invalid selection")
	}
	if kind == "source-dir" || kind == "verify-dir" {
		if info, err := os.Lstat(paths[0]); err != nil || !info.IsDir() {
			return nil, errors.New("directory required")
		}
		snapshot, err := audit.SnapshotDir(paths[0])
		if err != nil || len(snapshot.Manifest.Files) > 256 {
			return nil, errors.New("invalid source directory")
		}
		files := make([]pickerFile, 0, len(snapshot.Manifest.Files))
		for _, entry := range snapshot.Manifest.Files {
			if !audit.SafeRelative(entry.Path) {
				return nil, errors.New("invalid source path")
			}
			files = append(files, pickerFile{entry.Path, entry.Data})
		}
		return files, nil
	}
	if kind == "report" {
		name := filepath.Base(paths[0])
		if !audit.SafeRelative(name) || !strings.EqualFold(filepath.Ext(name), ".json") {
			return nil, errors.New("report JSON required")
		}
		raw, err := readPickerFile(paths[0], 1024*1024)
		if err != nil {
			return nil, err
		}
		return []pickerFile{{name, raw}}, nil
	}

	var budget audit.InputBudget
	files := make([]pickerFile, 0, len(paths))
	goFiles, lines := 0, 0
	seen := map[string]bool{}
	for _, path := range paths {
		name := filepath.Base(path)
		isGo := strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
		if !isGo && name != "audit-policy.json" && name != "go.work" && !audit.IsModuleMetadata(name) {
			continue
		}
		key := strings.ToLower(name)
		if seen[key] || !audit.SafeRelative(name) {
			return nil, errors.New("invalid source selection")
		}
		seen[key] = true
		max := int64(audit.MaxBytes)
		if name == "go.sum" {
			max = int64(audit.MaxChecksumBytes)
		}
		raw, err := readPickerFile(path, max)
		if err != nil || !budget.Add(name, int64(len(raw))) {
			return nil, errors.New("source selection exceeds limits")
		}
		if isGo {
			goFiles++
			lines += bytes.Count(raw, []byte{'\n'}) + 1
		}
		files = append(files, pickerFile{name, raw})
	}
	if goFiles == 0 || goFiles > audit.MaxFiles || lines > audit.MaxGoLines {
		return nil, errors.New("source files missing or over budget")
	}
	return files, nil
}

func readPickerFile(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("invalid selected file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("selected file changed")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != info.Size() || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("invalid selected bytes")
	}
	return data, nil
}
