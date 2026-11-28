// Read-only diagnostic of the same typed SDK success paths used by unified Run.
package main

import (
	"byns/audit/audit"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

type input struct {
	ID    string            `json:"case_id"`
	Path  string            `json:"path"`
	Files map[string]string `json:"files"`
}

func main() {
	manifest := flag.String("manifest", "", "pinned public source manifest")
	out := flag.String("out", "", "new output JSON")
	repeats := flag.Int("repeats", 3, "bounded analysis repetitions per same source")
	flag.Parse()
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		panic("PROJECT_ROOT_REQUIRED")
	}
	if *repeats < 1 || *repeats > 10 || *out == "" {
		panic("BOUNDED_REPEATS_AND_NEW_OUTPUT_REQUIRED")
	}
	raw, e := os.ReadFile(*manifest)
	if e != nil {
		panic(e)
	}
	var items []input
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&items) != nil || len(items) < 1 || len(items) > 128 {
		panic("BOUNDED_PINNED_SOURCE_MANIFEST_REQUIRED")
	}
	if decoder.Decode(new(interface{})) != io.EOF {
		panic("MANIFEST_TRAILING_DATA")
	}
	seen := map[string]bool{}
	rows := []map[string]interface{}{}
	for _, item := range items {
		if item.ID == "" || seen[item.ID] || !audit.SafeRelative(item.Path) {
			panic("INVALID_OR_DUPLICATE_INPUT")
		}
		seen[item.ID] = true
		s, e := audit.SnapshotDir(filepath.Join(root, filepath.FromSlash(item.Path)))
		if e != nil {
			panic(e)
		}
		if len(s.Manifest.Files) != len(item.Files) {
			panic("SOURCE_PIN_COUNT")
		}
		for _, f := range s.Manifest.Files {
			if item.Files[f.Path] != f.SHA256 {
				panic("SOURCE_PIN_MISMATCH")
			}
		}
		var analysis audit.SDKSuccessPathAnalysis194
		var hash string
		timings := []int64{}
		for i := 0; i < *repeats; i++ {
			start := time.Now()
			a := audit.SourceSDKSuccessPaths194(s)
			timings = append(timings, time.Since(start).Nanoseconds())
			h := audit.Hash(audit.JSON(a))
			if i > 0 && h != hash {
				panic("NONDETERMINISTIC_ANALYSIS")
			}
			analysis, hash = a, h
		}
		rows = append(rows, map[string]interface{}{"case_id": item.ID, "source_digest": s.Digest, "analysis": analysis, "analysis_sha256": hash, "analysis_ns": timings})
	}
	result := map[string]interface{}{"version": audit.SDKSuccessPathVersion194, "engine": audit.UnifiedVersion, "rows": rows, "source_executed": false, "model_requests": 0, "chain_writes": 0, "repeats_per_source": *repeats, "timing_scope": "Absolute read-only analysis after a single pinned snapshot per source; excludes snapshot IO, output encoding, model calls and content review. Repeats are the same sources, not independent samples or an online acceleration comparison."}
	f, e := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		panic(e)
	}
	if _, e = f.Write(audit.JSON(result)); e != nil {
		panic(e)
	}
	if e = f.Close(); e != nil {
		panic(e)
	}
	fmt.Println("BOUNDED_SDK_SUCCESS_PATHS_EXPORTED_WITHOUT_SOURCE_EXECUTION")
}
