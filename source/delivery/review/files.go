package review

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unicode/utf8"
)

// Reject duplicate keys, trailing documents, invalid UTF-8 and deep input.
func JSON(raw []byte, v interface{}) error {
	if len(raw) > Limit || !utf8.Valid(raw) {
		return fmt.Errorf("CONTENT_REVIEW_JSON_LIMIT_OR_ENCODING")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 64 {
			return fmt.Errorf("CONTENT_REVIEW_JSON_DEPTH")
		}
		t, e := d.Token()
		if e != nil {
			return e
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				key, e := d.Token()
				if e != nil {
					return e
				}
				s, ok := key.(string)
				if !ok || seen[s] {
					return fmt.Errorf("CONTENT_REVIEW_DUPLICATE_KEY")
				}
				seen[s] = true
				if e = walk(depth + 1); e != nil {
					return e
				}
			}
		case '[':
			for d.More() {
				if e = walk(depth + 1); e != nil {
					return e
				}
			}
		default:
			return fmt.Errorf("CONTENT_REVIEW_JSON_DELIMITER")
		}
		_, e = d.Token()
		return e
	}
	if e := walk(0); e != nil {
		return e
	}
	if _, e := d.Token(); e != io.EOF {
		return fmt.Errorf("CONTENT_REVIEW_TRAILING_JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}
func regularDir(path string) error {
	s, e := os.Lstat(path)
	if e != nil || !s.IsDir() || s.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("CONTENT_REVIEW_UNSAFE_DIRECTORY")
	}
	return nil
}
func readFile(dir, name string) ([]byte, error) { return readLimited(dir, name, Limit) }
func readLimited(dir, name string, limit int64) ([]byte, error) {
	if filepath.Base(name) != name || regularDir(dir) != nil {
		return nil, fmt.Errorf("CONTENT_REVIEW_UNSAFE_PATH")
	}
	path := filepath.Join(dir, name)
	info, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("CONTENT_REVIEW_FILE_TYPE_OR_SIZE")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("CONTENT_REVIEW_FILE_CHANGED")
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(raw)) > limit {
		return nil, fmt.Errorf("CONTENT_REVIEW_READ_LIMIT")
	}
	after, e := f.Stat()
	if e != nil || after.Size() != opened.Size() || !after.ModTime().Equal(opened.ModTime()) {
		return nil, fmt.Errorf("CONTENT_REVIEW_FILE_CHANGED")
	}
	return raw, nil
}
func FileRequest(path string) (Request, error) {
	var q Request
	dir, name := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	raw, e := readFile(dir, name)
	if e != nil {
		return q, e
	}
	e = JSON(raw, &q)
	return q, e
}
func writeOnce(dir, name string, raw []byte) error {
	if regularDir(dir) != nil {
		return fmt.Errorf("CONTENT_REVIEW_UNSAFE_DIRECTORY")
	}
	f, e := os.CreateTemp(dir, ".review-pending-")
	if e != nil {
		return e
	}
	temporary := f.Name()
	defer os.Remove(temporary)
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(raw)
	}
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Link(temporary, filepath.Join(dir, name))
}
