package web

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"
)

// This is an explicitly dated startup observation, never a live chain identity check.
func (s *Server) startupState() (string, string) {
	unknown := "链连接尚未检查；已配置不代表当前可用。"
	if !s.LocalChainCheckedAt.IsZero() {
		checked := s.LocalChainCheckedAt
		if time.Since(checked) > 24*time.Hour || time.Until(checked) > time.Minute {
			return "stale", "本地链启动时的核验记录已过期。可查询当前时间线查看连接状态。"
		}
		return "listening", "启动时已从本地链读回四阶段披露并核验两份报告。检查时间：" + displayShanghaiTime(checked)
	}
	path := filepath.Join(filepath.Dir(s.Work), "startup-readiness.json")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 16384 {
		return "not_checked", unknown
	}
	f, err := os.Open(path)
	if err != nil {
		return "not_checked", unknown
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || len(raw) > 16384 {
		return "not_checked", unknown
	}
	var record struct {
		CheckedAt string `json:"checked_at"`
		ChainTCP  string `json:"chain_tcp"`
	}
	if json.Unmarshal(raw, &record) != nil {
		return "not_checked", unknown
	}
	checked, err := time.Parse(time.RFC3339Nano, record.CheckedAt)
	if err != nil || time.Since(checked) > 24*time.Hour || time.Until(checked) > time.Minute {
		return "stale", "启动连接检查记录已过期，请重新运行启动检查。"
	}
	if record.ChainTCP == "unavailable" {
		return "unavailable", "启动检查：审计链连接未就绪，真实存证暂不可用；规则和 AI 功能可继续使用。检查时间：" + displayShanghaiTime(checked)
	}
	if record.ChainTCP == "listening" {
		return "listening", "启动 TCP 检查可达；链身份和合约仍需查询核验。检查时间：" + displayShanghaiTime(checked)
	}
	return "not_checked", unknown
}

func displayShanghaiTime(t time.Time) string {
	return t.In(time.FixedZone("Asia/Shanghai", 8*60*60)).Format("2006-01-02 15:04:05") + " 北京时间"
}
