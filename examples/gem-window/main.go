// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：起止时间戳窗口校验与锁定。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
package main

import (
	"errors"
	"log"
	"strconv"
	"strings"

	"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sandbox"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)

const name = "fixture_gem_window"

type Contract struct{}

func (c *Contract) InitContract() protogo.Response {
	owner, err := sdk.Instance.Origin()
	if err != nil || strings.TrimSpace(owner) == "" {
		return sdk.Error("初始化身份不可用")
	}
	if err := sdk.Instance.PutState("fixture_config", "owner", owner); err != nil {
		return sdk.Error("保存初始权限失败")
	}
	return sdk.Success([]byte("初始化完成"))
}

func (c *Contract) UpgradeContract() protogo.Response {
	return sdk.Success([]byte("升级完成"))
}

func (c *Contract) InvokeContract(method string) protogo.Response {
	switch method {
	case "Apply":
		return c.apply()
	case "Read":
		return c.read()
	default:
		return sdk.Error("未知业务方法")
	}
}

func (c *Contract) onlyAdmin() error {
	sender, err := sdk.Instance.Sender()
	if err != nil || sender == "" {
		return errors.New("调用者身份不可用")
	}
	owner, err := sdk.Instance.GetState("fixture_config", "owner")
	if err != nil || owner == "" || sender != owner {
		return errors.New("当前调用者无写入权限")
	}
	return nil
}

func (c *Contract) apply() protogo.Response {
	if err := c.onlyAdmin(); err != nil {
		return sdk.Error(err.Error())
	}
	args := sdk.Instance.GetArgs()
	id := strings.TrimSpace(string(args["id"]))
	if id == "" || len(id) > 96 {
		return sdk.Error("业务编号长度无效")
	}
	// 解析显式传入的起止时间戳与宽限秒数
	startTs, sErr := strconv.ParseInt(strings.TrimSpace(string(args["start_ts"])), 10, 64)
	endTs, eErr := strconv.ParseInt(strings.TrimSpace(string(args["end_ts"])), 10, 64)
	graceSec, gErr := strconv.ParseInt(strings.TrimSpace(string(args["grace_sec"])), 10, 64)
	if sErr != nil || eErr != nil || gErr != nil {
		return sdk.Error("时间窗口参数必须为有效的十进制整数")
	}

	// 校验纪元上下界、先后顺序、窗口跨度与宽限期比例
	const minEpoch int64 = 1700000000
	const maxEpoch int64 = 4102444800
	if startTs < minEpoch || startTs > maxEpoch || endTs < minEpoch || endTs > maxEpoch {
		return sdk.Error("起止时间戳超出允许的纪元区间")
	}
	if endTs <= startTs {
		return sdk.Error("结束时间戳必须大于开始时间戳")
	}
	duration := endTs - startTs
	if duration < 60 || duration > 2592000 {
		return sdk.Error("窗口持续时长须在60秒至30天之间")
	}
	if graceSec < 0 || graceSec > 3600 || graceSec > duration/2 {
		return sdk.Error("宽限秒数超出安全比例限制")
	}

	existing, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("读取时间窗口状态失败")
	}
	// 仅允许未初始化或草稿状态的窗口执行锁定
	if existing != "" && existing != "DRAFT" {
		return sdk.Error("时间窗口已锁定，不可覆盖")
	}

	deadline := endTs + graceSec
	startStr := strconv.FormatInt(startTs, 10)
	endStr := strconv.FormatInt(endTs, 10)
	deadlineStr := strconv.FormatInt(deadline, 10)
	windowVal := "LOCKED|" + startStr + "|" + endStr + "|" + deadlineStr

	if putErr := sdk.Instance.PutState(name, id, windowVal); putErr != nil {
		return sdk.Error("写入锁定时间窗口失败")
	}
	sdk.Instance.EmitEvent("window_locked", []string{id, startStr, endStr, deadlineStr})
	return sdk.Success([]byte(windowVal))
}

func (c *Contract) read() protogo.Response {
	id := strings.TrimSpace(string(sdk.Instance.GetArgs()["id"]))
	if id == "" || len(id) > 96 {
		return sdk.Error("业务编号长度无效")
	}
	value, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("读取业务记录失败")
	}
	return sdk.Success([]byte(value))
}

func main() {
	if err := sandbox.Start(new(Contract)); err != nil {
		log.Fatal(err)
	}
}
