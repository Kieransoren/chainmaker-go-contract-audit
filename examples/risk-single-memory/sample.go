//go:build ignore

// SYNTHETIC_ENGINEERING_FIXTURE
// 静态规则回归源码，仅包含独立检查片段。
package lintfixture

var sampleCount uint64

func sampleMemory() {
	sampleCount++
}
