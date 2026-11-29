//go:build ignore

// SYNTHETIC_ENGINEERING_FIXTURE
// 与 risk-mixed-clock-number 配对，演示使用业务时间参数并显式返回数值解析错误。
package lintfixture

import (
	"strconv"
	"time"
)

func sampleClock(businessTime time.Time) time.Time {
	return businessTime
}

func sampleNumber(value string) (int, error) {
	return strconv.Atoi(value)
}
