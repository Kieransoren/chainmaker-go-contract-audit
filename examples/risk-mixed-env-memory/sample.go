//go:build ignore

// SYNTHETIC_ENGINEERING_FIXTURE
// 静态规则回归源码，仅包含独立检查片段。
package lintfixture

import (
	"os"
)

func sampleEnvironment() bool {
	_, present := os.LookupEnv("AUDIT_SOURCE_FIXTURE_MARKER")
	return present
}

var sampleCount uint64

func sampleMemory() {
	sampleCount++
}
