package main

import (
	"byns/audit/audit"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"unicode/utf8"
)

func readCorrection(path string) (audit.CorrectionRequest, error) {
	var q audit.CorrectionRequest
	info, err := os.Stat(path)
	if err != nil {
		return q, err
	}
	if !info.Mode().IsRegular() {
		return q, fmt.Errorf("CORRECTION_FILE_NOT_REGULAR")
	}
	f, err := os.Open(path)
	if err != nil {
		return q, err
	}
	defer f.Close()
	const limit = 64 * 1024
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(raw) > limit || !utf8.Valid(raw) {
		return q, fmt.Errorf("CORRECTION_FILE_INVALID_OR_TOO_LARGE")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&q); err != nil {
		return q, fmt.Errorf("INVALID_CORRECTION_JSON: %w", err)
	}
	var extra interface{}
	if dec.Decode(&extra) != io.EOF {
		return q, fmt.Errorf("INVALID_CORRECTION_JSON_TRAILING_DATA")
	}
	return q, nil
}
