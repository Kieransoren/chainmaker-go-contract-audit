package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

const MaxFiles = 32
const MaxBytes = 512 * 1024
const MaxChecksumBytes = 200 * 1024
const MaxGoLines = 16 * 1024

// Allow JSON escaping of bounded source bytes plus request metadata.
const MaxSourceRequestBytes = 6*(MaxBytes+MaxChecksumBytes) + 512*1024

func checkGoLineBudget(s Snapshot) error {
	lines := 0
	for _, f := range s.Manifest.Files {
		if strings.HasSuffix(f.Path, ".go") {
			lines += bytes.Count(f.Data, []byte{'\n'}) + 1
		}
	}
	if lines > MaxGoLines {
		return fmt.Errorf("source line limit (%d)", MaxGoLines)
	}
	return nil
}

// InputBudget bounds the exact bytes included in the source snapshot. Go
// checksums take a separate budget because they bind dependencies but do not
// become Go source or model context.
type InputBudget struct {
	source, checksums int64
}

// IsModuleMetadata identifies Go module manifests and checksums within a snapshot.
func IsModuleMetadata(rel string) bool {
	base := filepath.Base(rel)
	return base == "go.mod" || base == "go.sum"
}

func (b *InputBudget) Add(name string, size int64) bool {
	used, limit := &b.source, int64(MaxBytes)
	if filepath.Base(name) == "go.sum" {
		used, limit = &b.checksums, int64(MaxChecksumBytes)
	}
	if size < 0 || size > limit-*used {
		return false
	}
	*used += size
	return true
}

// SnapshotDir reads inert bytes only: no go tooling, dependency download or source execution.
func SnapshotDir(root string) (Snapshot, error) {
	var s Snapshot
	s.Manifest.Version = "source-manifest/1.0"
	info, err := os.Lstat(root)
	if err != nil {
		return s, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return s, fmt.Errorf("input symlink rejected")
	}
	base := root
	if !info.IsDir() {
		base = filepath.Dir(root)
	}
	var budget InputBudget
	goCount := 0
	err = filepath.Walk(root, func(p string, info os.FileInfo, e error) error {
		if e != nil {
			return e
		}
		rel, e := filepath.Rel(base, p)
		if e != nil {
			return e
		}
		rel = filepath.ToSlash(rel)
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink rejected: %s", rel)
		}
		if info.IsDir() {
			if p != root && (strings.HasPrefix(info.Name(), ".") || map[string]bool{"vendor": true, "work": true, "outputs": true, "private": true, "node_modules": true}[info.Name()]) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		if !(strings.HasSuffix(rel, ".go") || IsModuleMetadata(rel) || rel == "go.work" || info.Name() == "audit-policy.json") {
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("non-regular input: %s", rel)
		}
		if !budget.Add(rel, info.Size()) {
			return fmt.Errorf("source size limit exceeded at %s", rel)
		}
		fh, e := os.Open(p)
		if e != nil {
			return e
		}
		b, e := io.ReadAll(io.LimitReader(fh, info.Size()+1))
		after, statErr := fh.Stat()
		closeErr := fh.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
		if statErr != nil {
			return statErr
		}
		if after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) || int64(len(b)) != after.Size() {
			return fmt.Errorf("input changed while snapshotting: %s", rel)
		}
		if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
			return fmt.Errorf("invalid UTF-8/NUL: %s", rel)
		}
		if strings.HasSuffix(rel, ".go") {
			goCount++
			if goCount > MaxFiles {
				return fmt.Errorf("too many Go files")
			}
		}
		s.Manifest.Files = append(s.Manifest.Files, File{Path: rel, Size: len(b), SHA256: Hash(b), Data: b})
		return nil
	})
	if err != nil {
		return s, err
	}
	if goCount == 0 {
		return s, fmt.Errorf("no Go source files")
	}
	sort.Slice(s.Manifest.Files, func(i, j int) bool { return s.Manifest.Files[i].Path < s.Manifest.Files[j].Path })
	seen := map[string]bool{}
	policySeen := false
	for _, f := range s.Manifest.Files {
		k := strings.ToLower(f.Path)
		if seen[k] {
			return s, fmt.Errorf("case-insensitive duplicate path")
		}
		seen[k] = true
		if filepath.Base(f.Path) == "audit-policy.json" {
			if policySeen || f.Path != "audit-policy.json" {
				return s, fmt.Errorf("exactly one root audit-policy.json is supported")
			}
			policySeen = true
			if err = rejectDuplicateKeys(f.Data); err != nil {
				return s, fmt.Errorf("policy duplicate or invalid JSON: %w", err)
			}
			d := json.NewDecoder(bytes.NewReader(f.Data))
			d.DisallowUnknownFields()
			if err = d.Decode(&s.Policy); err != nil {
				return s, fmt.Errorf("policy: %w", err)
			}
			var extra interface{}
			if d.Decode(&extra) != io.EOF {
				return s, fmt.Errorf("policy trailing data")
			}
			for _, r := range s.Policy.Numeric {
				if r.Min > r.Max {
					return s, fmt.Errorf("invalid numeric policy range")
				}
			}
			if err = validateCallerRequirements(s.Policy); err != nil {
				return s, err
			}
			if err = validateStoreMapRoles(s.Policy); err != nil {
				return s, err
			}
			if err = validateReplayRequirements(s.Policy); err != nil {
				return s, err
			}
		}
	}
	s.Digest = Hash(JSON(s.Manifest))
	return s, nil
}

func hasGoWorkspace(files []File) bool {
	for _, file := range files {
		if file.Path == "go.work" {
			return true
		}
	}
	return false
}

func SafeRelative(p string) bool {
	if p == "" || strings.Contains(p, "\\") || strings.Contains(p, ":") || strings.HasPrefix(p, "/") {
		return false
	}
	for _, v := range strings.Split(p, "/") {
		if v == "" || v == "." || v == ".." || strings.HasPrefix(v, ".") {
			return false
		}
	}
	return true
}
