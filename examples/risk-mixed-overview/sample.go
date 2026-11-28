//go:build ignore

// SYNTHETIC_ENGINEERING_FIXTURE
// 静态规则回归源码，仅包含独立检查片段。
package lintfixture

import (
	"os"
	"strconv"
	"time"
)

func sampleClock() time.Time {
	return time.Now()
}

func sampleElapsed(reference time.Time) time.Duration {
	return time.Since(reference)
}

func sampleEnvironment() bool {
	_, present := os.LookupEnv("AUDIT_SOURCE_FIXTURE_MARKER")
	return present
}

var sampleCount uint64

func sampleMemory() {
	sampleCount++
}

func sampleNumber(value string) int {
	number, _ := strconv.Atoi(value)
	return number
}

func sampleLimit(value string) int64 {
	number, _ := strconv.ParseInt(value, 10, 64)
	return number
}
