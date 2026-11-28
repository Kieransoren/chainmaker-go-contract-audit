package web

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

func openGGUFPick(ctx context.Context, picker, initial string) (string, error) {
	if info, err := os.Stat(initial); err != nil || !info.IsDir() {
		initial = filepath.Dir(initial)
	}
	if picker == "zenity" {
		out, err := exec.CommandContext(ctx, "zenity", "--file-selection", "--title=选择 GGUF 本地模型",
			"--filename="+initial+"/", "--file-filter=GGUF | *.gguf *.GGUF").Output()
		if e, ok := err.(*exec.ExitError); ok && e.ExitCode() == 1 {
			return "", nil
		}
		return strings.TrimRight(string(out), "\r\n"), err
	}
	windowsInitial, err := exec.CommandContext(ctx, "wslpath", "-a", "-w", initial).Output()
	if err != nil {
		return "", err
	}
	pathBase64 := base64.StdEncoding.EncodeToString([]byte(strings.TrimRight(string(windowsInitial), "\r\n")))
	const dialog = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$d = New-Object System.Windows.Forms.OpenFileDialog
$owner = New-Object System.Windows.Forms.Form
$owner.TopMost = $true
$owner.ShowInTaskbar = $false
$owner.Opacity = 0
$d.Title = '选择 GGUF 本地模型'
$d.Filter = 'GGUF 模型 (*.gguf)|*.gguf'
$d.CheckFileExists = $true
$d.RestoreDirectory = $true
$d.InitialDirectory = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('INITIAL_DIR'))
try {
  $owner.Show()
  if ($d.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::WriteLine([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($d.FileName)))
  }
} finally {
  $d.Dispose()
  $owner.Dispose()
}
`
	script := strings.Replace(dialog, "INITIAL_DIR", pathBase64, 1)
	u16 := utf16.Encode([]rune(script))
	wire := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(wire[2*i:], v)
	}
	result, err := exec.CommandContext(ctx, "powershell.exe", "-NoLogo", "-NoProfile", "-STA", "-WindowStyle", "Hidden",
		"-EncodedCommand", base64.StdEncoding.EncodeToString(wire)).Output()
	if err != nil {
		return "", err
	}
	selected := strings.TrimSpace(string(result))
	if selected == "" {
		return "", nil
	}
	native, err := base64.StdEncoding.DecodeString(selected)
	if err != nil {
		return "", err
	}
	linux, err := exec.CommandContext(ctx, "wslpath", "-a", "-u", string(native)).Output()
	return strings.TrimRight(string(linux), "\r\n"), err
}
