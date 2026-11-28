package web

import (
	"byns/audit/audit"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func (s *Server) localInputs(w http.ResponseWriter, r *http.Request) {
	root, err := os.Lstat(s.ExamplesDir)
	if err != nil || !root.IsDir() {
		failure(w, http.StatusNotFound, "LOCAL_SOURCE_DIRECTORY_UNAVAILABLE")
		return
	}
	folders := make([]string, 0)
	entries, err := os.ReadDir(s.ExamplesDir)
	if err != nil {
		failure(w, http.StatusNotFound, "LOCAL_SOURCE_DIRECTORY_UNAVAILABLE")
		return
	}
	for _, entry := range entries {
		if entry.IsDir() && audit.SafeRelative(entry.Name()) {
			folders = append(folders, entry.Name())
		}
	}
	if !r.URL.Query().Has("folder") {
		send(w, http.StatusOK, folders)
		return
	}
	folder := r.URL.Query().Get("folder")
	if !audit.SafeRelative(folder) || strings.Contains(folder, "/") {
		failure(w, http.StatusBadRequest, "INVALID_LOCAL_SOURCE_DIRECTORY")
		return
	}
	path := filepath.Join(s.ExamplesDir, folder)
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		failure(w, http.StatusNotFound, "LOCAL_SOURCE_DIRECTORY_NOT_FOUND")
		return
	}
	snapshot, err := audit.SnapshotDir(path)
	if err != nil || len(snapshot.Manifest.Files) > audit.MaxFiles+4 {
		failure(w, http.StatusUnprocessableEntity, "LOCAL_SOURCE_SNAPSHOT_UNAVAILABLE")
		return
	}
	type inputFile struct {
		Path string `json:"path"`
		Text string `json:"text"`
	}
	files := make([]inputFile, 0, len(snapshot.Manifest.Files))
	for _, file := range snapshot.Manifest.Files {
		if !audit.SafeRelative(file.Path) {
			failure(w, http.StatusUnprocessableEntity, "INVALID_LOCAL_SOURCE_PATH")
			return
		}
		files = append(files, inputFile{Path: file.Path, Text: string(file.Data)})
	}
	send(w, http.StatusOK, files)
}
