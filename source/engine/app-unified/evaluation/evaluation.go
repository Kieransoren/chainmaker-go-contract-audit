package evaluation

import (
	"byns/audit/audit"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"time"
)

type Span struct {
	Start int    `json:"start_byte"`
	End   int    `json:"end_byte"`
	Quote string `json:"quote"`
}
type Sample struct {
	ID       string `json:"sample_id"`
	Family   string `json:"family_id"`
	Split    string `json:"split"`
	Path     string `json:"path"`
	Category string `json:"category"`
	Defect   bool   `json:"defect_present"`
	Evidence *Span  `json:"evidence"`
}
type Dataset struct {
	Version     string   `json:"version"`
	Limitations string   `json:"limitations"`
	Samples     []Sample `json:"samples"`
}
type Counts struct {
	TP int `json:"tp"`
	FP int `json:"fp"`
	FN int `json:"fn"`
}
type Metrics struct {
	Counts
	Precision *float64 `json:"precision"`
	Recall    *float64 `json:"recall"`
	F1        *float64 `json:"f1"`
}
type Row struct {
	ID           string `json:"sample_id"`
	Family       string `json:"family_id"`
	Split        string `json:"split"`
	ReportID     string `json:"report_id"`
	SourceDigest string `json:"source_digest"`
	Counts
	Completed  bool        `json:"completed"`
	Error      string      `json:"error,omitempty"`
	DurationMS int64       `json:"duration_ms"`
	Usage      audit.Usage `json:"usage"`
}
type Summary struct {
	ID                   string              `json:"evaluation_id"`
	Mode                 string              `json:"mode"`
	Split                string              `json:"split"`
	CreatedAt            string              `json:"created_at"`
	DatasetDigest        string              `json:"dataset_digest"`
	LabelDigest          string              `json:"label_digest"`
	RulesDigest          string              `json:"rule_digest"`
	PromptDigest         string              `json:"prompt_digest"`
	DatasetVersion       string              `json:"dataset_version"`
	Limitations          string              `json:"limitations"`
	Samples              int                 `json:"sample_count"`
	Completed            int                 `json:"completed"`
	Metrics              Metrics             `json:"metrics"`
	ByCategory           map[string]Metrics  `json:"by_category"`
	Rows                 []Row               `json:"rows"`
	Requests             int                 `json:"requests"`
	EstimatedCost        float64             `json:"estimated_cost_cny"`
	UnknownCostResponses int                 `json:"unknown_cost_responses"`
	Macro                map[string]*float64 `json:"macro"`
	MacroDenominators    map[string]int      `json:"macro_denominators"`
	SampleConfusion      map[string]int      `json:"sample_confusion"`
	Latency              map[string]float64  `json:"wall_latency_ms"`
}

func metrics(c Counts) Metrics {
	m := Metrics{Counts: c}
	if c.TP+c.FP > 0 {
		v := float64(c.TP) / float64(c.TP+c.FP)
		m.Precision = &v
	}
	if c.TP+c.FN > 0 {
		v := float64(c.TP) / float64(c.TP+c.FN)
		m.Recall = &v
	}
	if 2*c.TP+c.FP+c.FN > 0 {
		v := float64(2*c.TP) / float64(2*c.TP+c.FP+c.FN)
		m.F1 = &v
	}
	return m
}
func Score(s Sample, findings []audit.Finding) Counts {
	total := Counts{}
	for _, c := range CategoryScores(s, findings) {
		total.TP += c.TP
		total.FP += c.FP
		total.FN += c.FN
	}
	return total
}
func CategoryScores(s Sample, findings []audit.Finding) map[string]Counts {
	out := map[string]Counts{}
	c := Counts{}
	matched := false
	for _, f := range findings {
		c = out[f.Category]
		if s.Defect && !matched && s.Evidence != nil && f.Category == s.Category && f.Evidence.File == "main.go" && f.Evidence.Start < s.Evidence.End && s.Evidence.Start < f.Evidence.End {
			c.TP++
			matched = true
		} else {
			c.FP++
		}
		out[f.Category] = c
	}
	if s.Defect && !matched {
		c = out[s.Category]
		c.FN++
		out[s.Category] = c
	}
	return out
}
func Run(ctx context.Context, manifest, output, mode, split string, model audit.ModelConfig) (Summary, error) {
	var sum Summary
	if mode == "assist" {
		return sum, fmt.Errorf("assist preserves rule findings by design; evaluate explanations separately, not as an independent detection baseline")
	}
	if mode != "rule" && model.Kind != "live" {
		return sum, fmt.Errorf("LLM/HYBRID measured baselines require a real model; mock is only for engineering tests")
	}
	if mode != "rule" && !model.AllowLive {
		return sum, fmt.Errorf("live model not authorized; no experiment run")
	}
	raw, e := os.ReadFile(manifest)
	if e != nil {
		return sum, e
	}
	var data Dataset
	if e = json.Unmarshal(raw, &data); e != nil {
		return sum, e
	}
	if split != "all" && split != "dev" && split != "val" && split != "test" {
		return sum, fmt.Errorf("invalid split")
	}
	sum = Summary{ID: audit.NewID(), Mode: mode, Split: split, CreatedAt: audit.Now(), DatasetDigest: audit.Hash(raw), RulesDigest: audit.RuleDigest(), PromptDigest: audit.Hash([]byte(audit.Prompt)), DatasetVersion: data.Version, Limitations: data.Limitations, ByCategory: map[string]Metrics{}, Rows: []Row{}}
	sum.LabelDigest = audit.Hash(raw)
	sum.SampleConfusion = map[string]int{"tp": 0, "fp": 0, "tn": 0, "fn": 0, "abstain": 0}
	sum.Macro = map[string]*float64{}
	sum.MacroDenominators = map[string]int{}
	sum.Latency = map[string]float64{}
	seen := map[string]string{}
	ids := map[string]bool{}
	for _, s := range data.Samples {
		if ids[s.ID] {
			return sum, fmt.Errorf("duplicate sample ID")
		}
		ids[s.ID] = true
		if old, ok := seen[s.Family]; ok && old != s.Split {
			return sum, fmt.Errorf("family leaks across splits")
		}
		seen[s.Family] = s.Split
		if !audit.SafeRelative(s.Path) {
			return sum, fmt.Errorf("unsafe sample path")
		}
	}
	store := audit.Store{Root: filepath.Join(output, "eval-"+sum.ID, "reports")}
	total := Counts{}
	by := map[string]Counts{}
	for _, category := range audit.Categories {
		by[category] = Counts{}
	}
	var durations []float64
	for _, sample := range data.Samples {
		if split != "all" && sample.Split != split {
			continue
		}
		sum.Samples++
		start := time.Now()
		r, err := audit.Run(ctx, store, audit.Request{Path: filepath.Join(filepath.Dir(manifest), filepath.FromSlash(sample.Path)), Project: sample.ID, Version: data.Version, Mode: mode, Model: model})
		row := Row{ID: sample.ID, Family: sample.Family, Split: sample.Split, DurationMS: time.Since(start).Milliseconds()}
		row.SourceDigest = r.SourceDigest
		categoryCounts := map[string]Counts{}
		if err != nil {
			row.Error = err.Error()
			if sample.Defect {
				row.FN = 1
				categoryCounts[sample.Category] = Counts{FN: 1}
			}
		} else {
			row.ReportID = r.ID
			row.Usage = r.Usage
			row.Counts = Score(sample, r.Findings)
			categoryCounts = CategoryScores(sample, r.Findings)
			if sample.Defect {
				dir, _ := store.Dir(r.ID)
				source, sourceErr := os.ReadFile(filepath.Join(dir, "source", "main.go"))
				span := sample.Evidence
				if sourceErr != nil || span == nil || span.Start < 0 || span.End <= span.Start || span.End > len(source) || string(source[span.Start:span.End]) != span.Quote {
					return sum, fmt.Errorf("gold evidence invalid: %s", sample.ID)
				}
			}
			row.Completed = len(r.Diagnostics) == 0 && (mode == "rule" || r.AIStatus == "OK")
			if row.Completed {
				sum.Completed++
			}
			sum.Requests += r.Usage.Requests
			sum.EstimatedCost += r.Usage.CostEstimate
			if r.Usage.Requests > 0 && !r.Usage.CostKnown {
				sum.UnknownCostResponses++
			}
		}
		if !row.Completed {
			sum.SampleConfusion["abstain"]++
			if sample.Defect {
				sum.SampleConfusion["fn"]++
			}
		} else if sample.Defect {
			if len(r.Findings) > 0 {
				sum.SampleConfusion["tp"]++
			} else {
				sum.SampleConfusion["fn"]++
			}
		} else {
			if len(r.Findings) > 0 {
				sum.SampleConfusion["fp"]++
			} else {
				sum.SampleConfusion["tn"]++
			}
		}
		durations = append(durations, float64(row.DurationMS))
		total.TP += row.TP
		total.FP += row.FP
		total.FN += row.FN
		for category, counts := range categoryCounts {
			c := by[category]
			c.TP += counts.TP
			c.FP += counts.FP
			c.FN += counts.FN
			by[category] = c
		}
		sum.Rows = append(sum.Rows, row)
	}
	if sum.Samples == 0 {
		return sum, fmt.Errorf("no samples selected")
	}
	sum.Metrics = metrics(total)
	for k, c := range by {
		sum.ByCategory[k] = metrics(c)
	}
	for _, metric := range []string{"precision", "recall", "f1"} {
		total := 0.0
		count := 0
		for _, m := range sum.ByCategory {
			var v *float64
			switch metric {
			case "precision":
				v = m.Precision
			case "recall":
				v = m.Recall
			case "f1":
				v = m.F1
			}
			if v != nil {
				total += *v
				count++
			}
		}
		if count > 0 {
			value := total / float64(count)
			sum.Macro[metric] = &value
		}
		sum.MacroDenominators[metric] = count
	}
	sort.Float64s(durations)
	totalDuration := 0.0
	for _, v := range durations {
		totalDuration += v
	}
	sum.Latency["mean"] = totalDuration / float64(len(durations))
	n := len(durations)
	median := durations[n/2]
	if n%2 == 0 {
		median = (durations[n/2-1] + median) / 2
	}
	sum.Latency["median"] = median
	if n >= 20 {
		sum.Latency["p95"] = durations[int(math.Ceil(float64(n)*0.95))-1]
	}
	signature := sum.LabelDigest
	for _, row := range sum.Rows {
		signature += "\n" + row.ID + ":" + row.SourceDigest
	}
	sum.DatasetDigest = audit.Hash([]byte(signature))
	path := filepath.Join(output, "eval-"+sum.ID)
	if e = audit.AtomicWrite(filepath.Join(path, "summary.json"), audit.JSON(sum)); e != nil {
		return sum, e
	}
	md := fmt.Sprintf("# 受控样本评测记录\n\n模式：%s；分区：%s；样本：%d；完成：%d。\n\nTP=%d，FP=%d，FN=%d。\n\n数据限制：%s\n\n这是自编结构模式样本上的结果，不能推断生产合约检测效果。模型模式未执行时不填充对应分数。\n\n原始逐样本记录见 summary.json，报告在 reports/。\n", mode, split, sum.Samples, sum.Completed, total.TP, total.FP, total.FN, data.Limitations)
	e = audit.AtomicWrite(filepath.Join(path, "评测记录.md"), []byte(md))
	return sum, e
}
