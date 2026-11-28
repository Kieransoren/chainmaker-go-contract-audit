package web

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

func nativePickerBackend() string {
	if os.Getenv("WSL_DISTRO_NAME") != "" {
		if _, err := exec.LookPath("powershell.exe"); err == nil {
			return "windows"
		}
	} else if os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" {
		if _, err := exec.LookPath("zenity"); err == nil {
			return "zenity"
		}
	}
	return ""
}

type pickerSpec struct {
	title, windowsFilter, linuxFilter string
	directory, multiple               bool
}

var pickerSpecs = map[string]pickerSpec{
	"model":      {"选择 GGUF 本地模型", "GGUF 模型 (*.gguf)|*.gguf", "GGUF | *.gguf *.GGUF", false, false},
	"source":     {"选择合约源码文件", "合约源码与配置|*.go;*.json;*.mod;*.sum;*.work", "合约源码与配置 | *.go *.json *.mod *.sum *.work", false, true},
	"source-dir": {"选择合约源码目录", "", "", true, false},
	"report":     {"选择待核验的报告 JSON", "报告 JSON (*.json)|*.json", "报告 JSON | *.json *.JSON", false, false},
	"verify-dir": {"选择报告对应的源码目录", "", "", true, false},
}

func openGGUFPick(ctx context.Context, picker, initial string) (string, error) {
	paths, err := openNativePick(ctx, picker, initial, pickerSpecs["model"])
	if err != nil || len(paths) == 0 {
		return "", err
	}
	return paths[0], nil
}

func openNativePick(ctx context.Context, picker, initial string, spec pickerSpec) ([]string, error) {
	if info, err := os.Stat(initial); err != nil || !info.IsDir() {
		initial = filepath.Dir(initial)
	}
	if picker == "zenity" {
		args := []string{"--file-selection", "--title=" + spec.title, "--filename=" + initial + "/"}
		switch {
		case spec.directory:
			args = append(args, "--directory")
		case spec.multiple:
			args = append(args, "--multiple", "--separator=\x1f")
		}
		if spec.linuxFilter != "" {
			args = append(args, "--file-filter="+spec.linuxFilter)
		}
		out, err := exec.CommandContext(ctx, "zenity", args...).Output()
		if e, ok := err.(*exec.ExitError); ok && e.ExitCode() == 1 {
			return nil, nil
		}
		selected := strings.TrimSuffix(string(out), "\n")
		if err != nil || selected == "" {
			return nil, err
		}
		return strings.Split(selected, "\x1f"), nil
	}
	if picker != "windows" {
		return nil, errors.New("native file picker unavailable")
	}
	windowsInitial, err := exec.CommandContext(ctx, "wslpath", "-a", "-w", initial).Output()
	if err != nil {
		return nil, err
	}
	const dialog = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$owner = New-Object System.Windows.Forms.Form
$owner.Text = 'DIALOG_TITLE'
$owner.TopMost = $true
$owner.StartPosition = 'CenterScreen'
$owner.Width = 320
$owner.Height = 100
$owner.MinimizeBox = $false
$owner.MaximizeBox = $false
$hint = New-Object System.Windows.Forms.Label
$hint.Dock = 'Fill'
$hint.TextAlign = 'MiddleCenter'
$hint.Text = '请在文件窗口完成选择，或点击取消。'
$owner.Controls.Add($hint)
$initial = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('INITIAL_DIR'))
if (CHOOSE_DIRECTORY) {
  $d = New-Object System.Windows.Forms.FolderBrowserDialog
  $d.Description = 'DIALOG_TITLE'
  $d.ShowNewFolderButton = $false
  $d.SelectedPath = $initial
} else {
  $d = New-Object System.Windows.Forms.OpenFileDialog
  $d.Title = 'DIALOG_TITLE'
  $d.Filter = 'DIALOG_FILTER'
  $d.Multiselect = CHOOSE_MULTIPLE
  $d.CheckFileExists = $true
  $d.RestoreDirectory = $true
  $d.InitialDirectory = $initial
}
try {
  $owner.Show()
  if ($d.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) {
    $paths = if (CHOOSE_DIRECTORY) { @($d.SelectedPath) } else { $d.FileNames }
    foreach ($path in $paths) {
      [Console]::WriteLine([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($path)))
    }
  }
} finally {
  $d.Dispose()
  $owner.Dispose()
}
`
	psBool := func(value bool) string {
		if value {
			return "$true"
		}
		return "$false"
	}
	script := strings.NewReplacer(
		"INITIAL_DIR", base64.StdEncoding.EncodeToString([]byte(strings.TrimRight(string(windowsInitial), "\r\n"))),
		"DIALOG_TITLE", spec.title, "DIALOG_FILTER", spec.windowsFilter,
		"CHOOSE_DIRECTORY", psBool(spec.directory), "CHOOSE_MULTIPLE", psBool(spec.multiple),
	).Replace(dialog)
	u16 := utf16.Encode([]rune(script))
	wire := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(wire[2*i:], v)
	}
	result, err := exec.CommandContext(ctx, "powershell.exe", "-NoLogo", "-NoProfile", "-STA", "-WindowStyle", "Hidden",
		"-EncodedCommand", base64.StdEncoding.EncodeToString(wire)).Output()
	if err != nil {
		return nil, err
	}
	lines := strings.Fields(string(result))
	if len(lines) > 256 {
		return nil, errors.New("too many selected paths")
	}
	paths := make([]string, 0, len(lines))
	for _, line := range lines {
		native, err := base64.StdEncoding.DecodeString(line)
		if err != nil {
			return nil, err
		}
		linux, err := exec.CommandContext(ctx, "wslpath", "-a", "-u", string(native)).Output()
		if err != nil {
			return nil, err
		}
		paths = append(paths, strings.TrimRight(string(linux), "\r\n"))
	}
	return paths, nil
}
