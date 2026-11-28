// Validation harness for the SAME Run called by the production UI; public manifest only.
package main

import (
	"byns/audit/audit"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"time"
)

type input struct {
	ID    string            `json:"case_id"`
	Path  string            `json:"path"`
	Files map[string]string `json:"files"`
}
type contextID struct{}
type recorder struct {
	base     http.RoundTripper
	dir      string
	attempts int64
	maximum  int64
}

func (r *recorder) RoundTrip(q *http.Request) (*http.Response, error) {
	if q.URL.String() != "https://api.deepseek.com/chat/completions" {
		return nil, fmt.Errorf("OFFICIAL_ROUTE_REQUIRED")
	}
	body, e := io.ReadAll(io.LimitReader(q.Body, 128*1024+1))
	q.Body.Close()
	if e != nil || len(body) > 128*1024 {
		return nil, fmt.Errorf("REQUEST_LIMIT")
	}
	for _, field := range []string{"expected_categories", "defect_present", "policy_violation", "label_basis", "label_matches_observation"} {
		if bytes.Contains(body, []byte(field)) {
			return nil, fmt.Errorf("PRIVATE_LABEL_INPUT_REJECTED")
		}
	}
	n := atomic.AddInt64(&r.attempts, 1)
	if n > r.maximum {
		return nil, fmt.Errorf("REQUEST_CAP")
	}
	id, _ := q.Context().Value(contextID{}).(string)
	if e = audit.AtomicWrite(filepath.Join(r.dir, fmt.Sprintf("%02d-%s.json", n, id)), body); e != nil {
		return nil, e
	}
	q.Body = io.NopCloser(bytes.NewReader(body))
	return r.base.RoundTrip(q)
}
func main() {
	manifest := flag.String("manifest", "", "public source pins")
	out := flag.String("out", "", "new output directory")
	noCallerTools := flag.Bool("no-caller-tools", false, "internal ablation: parse identical policy but omit source caller tool")
	flag.Parse()
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	raw, e := os.ReadFile(*manifest)
	if e != nil {
		panic(e)
	}
	var items []input
	if json.Unmarshal(raw, &items) != nil || len(items) < 1 || len(items) > 12 {
		panic("BOUNDED_MANIFEST_REQUIRED")
	}
	ids := map[string]bool{}
	for _, v := range items {
		if !regexp.MustCompile(`^[a-f0-9]{12}$`).MatchString(v.ID) || ids[v.ID] || !audit.SafeRelative(v.Path) {
			panic("INPUT_ID_OR_PATH_INVALID")
		}
		ids[v.ID] = true
	}
	if e = os.Mkdir(*out, 0700); e != nil {
		panic(e)
	}
	config, e := audit.DeepSeekConfig(os.Getenv("AUDIT_DEEPSEEK_KEY"))
	if e != nil {
		panic("CREDENTIAL_REQUIRED")
	}
	http.DefaultTransport = &recorder{base: http.DefaultTransport, dir: filepath.Join(*out, "requests"), maximum: int64(3 * len(items))}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	rows := make([]map[string]interface{}, len(items))
	start := time.Now()
	enqueued := make([]time.Time, len(items))
	jobs := make(chan int, len(items))
	for i := range items {
		enqueued[i] = time.Now()
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				item := items[i]
				begin := time.Now()
				row := map[string]interface{}{"case_id": item.ID, "status": "FAILED"}
				row["queue_ms"] = begin.Sub(enqueued[i]).Milliseconds()
				row["enqueued_offset_ms"] = enqueued[i].Sub(start).Milliseconds()
				row["worker_start_offset_ms"] = begin.Sub(start).Milliseconds()
				finish := func() {
					done := time.Now()
					row["total_ms"] = done.Sub(begin).Milliseconds()
					row["service_ms"] = row["total_ms"]
					row["end_to_end_ms"] = done.Sub(enqueued[i]).Milliseconds()
					row["worker_end_offset_ms"] = done.Sub(start).Milliseconds()
				}
				path := filepath.Join(root, filepath.FromSlash(item.Path))
				snapshot, e := audit.SnapshotDir(path)
				if e != nil || len(snapshot.Manifest.Files) != len(item.Files) {
					row["error"] = "SNAPSHOT_OR_PIN_ERROR"
					finish()
					rows[i] = row
					continue
				}
				valid := true
				for _, f := range snapshot.Manifest.Files {
					if item.Files[f.Path] != f.SHA256 {
						valid = false
					}
				}
				if !valid {
					row["error"] = "SOURCE_PIN_MISMATCH"
					finish()
					rows[i] = row
					continue
				}
				report, e := audit.Run(context.WithValue(ctx, contextID{}, item.ID), audit.Store{Root: filepath.Join(*out, "store", item.ID)}, audit.Request{Path: path, Project: item.ID, Version: "new-structure-evaluation", Mode: "audit", Model: config, DisableCallerToolsForEvaluation: *noCallerTools})
				row["report"] = report
				row["findings"] = report.Findings
				row["usage"] = report.Usage
				finish()
				if e != nil {
					row["error"] = e.Error()
				} else {
					row["status"] = "COMPLETE"
					if report.Quality == nil || report.Quality.Execution != "COMPLETE" || report.SourceDigest != snapshot.Digest {
						row["status"] = "PARTIAL"
					}
				}
				rows[i] = row
			}
		}()
	}
	wg.Wait()
	value := map[string]interface{}{"mode": "audit", "workers": 4, "tasks": rows, "wall_ms": time.Since(start).Milliseconds(), "label_input": false, "real_chain_writes": 0, "semantic_status": "UNREVIEWED", "resources": audit.UnifiedResourceStats()}
	value["caller_tools_disabled_for_evaluation"] = *noCallerTools
	if e = audit.AtomicWrite(filepath.Join(*out, "results.json"), audit.JSON(value)); e != nil {
		panic(e)
	}
	fmt.Println(string(audit.JSON(map[string]interface{}{"tasks": len(rows), "wall_ms": value["wall_ms"]})))
}
