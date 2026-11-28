//go:build ignore

// SYNTHETIC_ENGINEERING_FIXTURE
// 静态规则回归源码，仅包含独立检查片段。
package lintfixture

import (
	"time"
)

func sampleClock() time.Time {
	return time.Now()
}

func sampleElapsed(reference time.Time) time.Duration {
	return time.Since(reference)
}
