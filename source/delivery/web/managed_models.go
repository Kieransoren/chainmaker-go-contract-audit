package web

import (
	"byns/audit/audit"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const ggufContext = 16384

type modelSelection struct {
	State      string   `json:"state"`
	Model      string   `json:"model,omitempty"`
	Error      string   `json:"error,omitempty"`
	Native     bool     `json:"native_picker"`
	Folder     []string `json:"project_models"`
	ActiveScan bool     `json:"active_scan"`
}

type ggufProcess struct {
	config audit.ModelConfig
	stop   context.CancelFunc
	done   chan struct{}
}

type managedModels struct {
	ctx           context.Context
	cancel        context.CancelFunc
	executable    string
	modelDir      string
	picker        string
	mu            sync.Mutex
	state         modelSelection
	process       *ggufProcess
	active        bool
	task          sync.WaitGroup
	lastDirectory string
}

func (s *Server) EnableManagedModels(path, modelDir string) {
	if path == "" {
		path, _ = exec.LookPath("llama-server")
	}
	if path != "" {
		path, _ = filepath.Abs(path)
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &managedModels{ctx: ctx, cancel: cancel, executable: path, modelDir: modelDir, lastDirectory: modelDir,
		state: modelSelection{State: "UNSELECTED"}}
	if path == "" {
		m.state.State = "RUNTIME_UNAVAILABLE"
	}
	if os.Getenv("WSL_DISTRO_NAME") != "" {
		if _, err := exec.LookPath("powershell.exe"); err == nil {
			m.picker = "windows"
		}
	} else if os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" {
		if _, err := exec.LookPath("zenity"); err == nil {
			m.picker = "zenity"
		}
	}
	s.managedModels = m
}

var ggufShard = regexp.MustCompile(`(?i)-([0-9]{5})-of-[0-9]{5}\.gguf$`)

func modelEntry(name string) bool {
	part := ggufShard.FindStringSubmatch(name)
	return strings.EqualFold(filepath.Ext(name), ".gguf") && (len(part) == 0 || part[1] == "00001")
}

func (m *managedModels) status() modelSelection {
	m.mu.Lock()
	status := m.state
	status.Native = m.picker != ""
	status.ActiveScan = m.active
	m.mu.Unlock()
	status.Folder = make([]string, 0)
	entries, _ := os.ReadDir(m.modelDir)
	for _, entry := range entries {
		if entry.Type().IsRegular() && modelEntry(entry.Name()) && audit.SafeRelative(entry.Name()) {
			status.Folder = append(status.Folder, entry.Name())
		}
	}
	return status
}

func (s *Server) localModelSelection(w http.ResponseWriter, r *http.Request) {
	m := s.managedModels
	if m == nil {
		failure(w, http.StatusNotFound, "LOCAL_MODEL_SELECTION_UNAVAILABLE")
		return
	}
	if r.Method == http.MethodGet {
		send(w, http.StatusOK, m.status())
		return
	}
	var req struct {
		File string `json:"file,omitempty"`
	}
	if decode(r, &req) != nil {
		failure(w, http.StatusBadRequest, "INVALID_MODEL_SELECTION")
		return
	}
	if code := m.choose(req.File); code != "" {
		failure(w, http.StatusConflict, code)
		return
	}
	send(w, http.StatusAccepted, m.status())
}

func (m *managedModels) choose(file string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.executable == "" || m.ctx.Err() != nil {
		return "LOCAL_RUNTIME_UNAVAILABLE"
	}
	if m.active || m.state.State == "SELECTING" || m.state.State == "LOADING" {
		return "LOCAL_MODEL_BUSY"
	}
	if file == "" && m.picker == "" {
		return "LOCAL_MODEL_PICKER_UNAVAILABLE"
	}
	path := ""
	if file != "" {
		if !audit.SafeRelative(file) || filepath.Base(file) != file || !modelEntry(file) {
			return "INVALID_MODEL_SELECTION"
		}
		path = filepath.Join(m.modelDir, file)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return "LOCAL_MODEL_FILE_UNAVAILABLE"
		}
	}
	m.state.State, m.state.Error = "SELECTING", ""
	m.task.Add(1)
	go func(initial string) {
		defer m.task.Done()
		m.selectModel(path, initial)
	}(m.lastDirectory)
	return ""
}

func (m *managedModels) acquire() (audit.ModelConfig, func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active || m.state.State != "READY" || m.process == nil {
		return audit.ModelConfig{}, nil
	}
	m.active = true
	return m.process.config, func() {
		m.mu.Lock()
		m.active = false
		m.mu.Unlock()
	}
}

func (m *managedModels) close() {
	m.mu.Lock()
	m.cancel()
	m.mu.Unlock()
	m.task.Wait()
}

func (m *managedModels) selectModel(path, initial string) {
	if path == "" {
		ctx, cancel := context.WithTimeout(m.ctx, 5*time.Minute)
		selected, err := openGGUFPick(ctx, m.picker, initial)
		cancel()
		if err != nil {
			m.selectionFailed("LOCAL_MODEL_PICKER_FAILED")
			return
		}
		if selected == "" {
			m.selectionFailed("CANCELLED")
			return
		}
		path = selected
	}
	info, err := validateGGUF(path)
	if err != nil {
		m.selectionFailed(err.Error())
		return
	}
	m.mu.Lock()
	previous := m.process
	m.process = nil
	m.state = modelSelection{State: "LOADING", Model: filepath.Base(path)}
	m.mu.Unlock()
	if previous != nil {
		previous.stop()
		<-previous.done
	}

	process, err := m.launch(path, info)
	if err != nil {
		m.selectionFailed("LOCAL_MODEL_LOAD_FAILED")
		return
	}
	m.mu.Lock()
	if m.ctx.Err() != nil {
		m.mu.Unlock()
		process.stop()
		<-process.done
		return
	}
	m.process = process
	m.lastDirectory = filepath.Dir(path)
	m.state.State = "READY"
	m.mu.Unlock()
	<-process.done
	m.mu.Lock()
	if m.process == process {
		m.process = nil
		if m.state.State == "READY" {
			m.state.State, m.state.Error = "UNSELECTED", "LOCAL_MODEL_STOPPED"
		}
	}
	m.mu.Unlock()
}

func (m *managedModels) selectionFailed(code string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.State = "UNSELECTED"
	if m.process != nil {
		m.state.State = "READY"
	}
	m.state.Error = code
}

func validateGGUF(path string) (os.FileInfo, error) {
	if !filepath.IsAbs(path) || !modelEntry(filepath.Base(path)) {
		return nil, errors.New("LOCAL_MODEL_GGUF_OR_FIRST_SHARD_REQUIRED")
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("LOCAL_MODEL_FILE_UNAVAILABLE")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("LOCAL_MODEL_FILE_UNAVAILABLE")
	}
	defer file.Close()
	var header [4]byte
	if _, err = io.ReadFull(file, header[:]); err != nil || string(header[:]) != "GGUF" {
		return nil, errors.New("LOCAL_MODEL_FILE_NOT_GGUF")
	}
	return info, nil
}

func (m *managedModels) launch(path string, info os.FileInfo) (*ggufProcess, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	locator := fmt.Sprintf("%s\n%d\n%d", path, info.Size(), info.ModTime().UnixNano())
	alias := strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || r == ',' {
			return '_'
		}
		return r
	}, filepath.Base(path)) + "@" + audit.Hash([]byte(locator))[:12]
	key := audit.NewID()
	config := audit.GGUFModelConfig(alias, port, key, ggufContext)
	ctx, cancel := context.WithCancel(m.ctx)
	threads := runtime.NumCPU()
	if threads > 8 {
		threads = 8
	}
	command := exec.CommandContext(ctx, m.executable,
		"--model", path, "--alias", alias, "--host", "127.0.0.1", "--port", strconv.Itoa(port),
		"--api-key", key, "--ctx-size", strconv.Itoa(ggufContext), "--parallel", "1",
		"--threads", strconv.Itoa(threads), "--no-webui", "--no-slots", "--offline")
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "LLAMA_ARG_") {
			command.Env = append(command.Env, entry)
		}
	}
	if err = command.Start(); err != nil {
		cancel()
		return nil, err
	}
	process := &ggufProcess{config: config, stop: cancel, done: make(chan struct{})}
	go func() { _ = command.Wait(); close(process.done) }()
	base := "http://127.0.0.1:" + strconv.Itoa(port)
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	timeout := time.NewTimer(150 * time.Second)
	defer timeout.Stop()
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-process.done:
			cancel()
			return nil, errors.New("llama-server stopped")
		case <-ctx.Done():
			cancel()
			<-process.done
			return nil, ctx.Err()
		case <-timeout.C:
			cancel()
			<-process.done
			return nil, errors.New("llama-server loading timeout")
		case <-ticker.C:
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/models", nil)
			req.Header.Set("Authorization", "Bearer "+key)
			res, err := client.Do(req)
			if err != nil {
				continue
			}
			var list struct {
				Data []struct {
					ID string `json:"id"`
				} `json:"data"`
			}
			if res.StatusCode == http.StatusOK {
				err = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&list)
			}
			res.Body.Close()
			if err == nil && len(list.Data) == 1 && list.Data[0].ID == alias {
				return process, nil
			}
		}
	}
}
