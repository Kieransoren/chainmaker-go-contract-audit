//go:build ignore

// SYNTHETIC_ENGINEERING_FIXTURE
// 静态规则回归源码，仅包含独立检查片段。
package lintfixture

import (
	"strconv"
)

func sampleNumber(value string) int {
	number, _ := strconv.Atoi(value)
	return number
}
