// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：批次箱数与总件数一致性核验。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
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

const name = "fixture_gem_batchtotal"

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
	// 查询当前批次记录状态，仅允许首次登记
	current, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("读取批次状态失败")
	}
	if current != "" {
		return sdk.Error("批次记录已存在，不可重复核验")
	}

	rawItems := strings.TrimSpace(string(args["items"]))
	rawCount := strings.TrimSpace(string(args["expected_count"]))
	rawTotal := strings.TrimSpace(string(args["expected_total"]))
	if rawItems == "" || rawCount == "" || rawTotal == "" {
		return sdk.Error("缺少必要的批次核验参数")
	}

	expectedCount, err := strconv.Atoi(rawCount)
	if err != nil || expectedCount < 1 || expectedCount > 50 {
		return sdk.Error("预期箱数超出有效范围")
	}
	expectedTotal, err := strconv.Atoi(rawTotal)
	if err != nil || expectedTotal < 1 || expectedTotal > 500000 {
		return sdk.Error("预期总件数超出有效范围")
	}

	// 拆分各箱明细并在有界范围内累加核对
	parts := strings.Split(rawItems, ",")
	if len(parts) != expectedCount {
		return sdk.Error("明细箱数与预期箱数不一致")
	}

	sum := 0
	for _, part := range parts {
		qty, parseErr := strconv.Atoi(strings.TrimSpace(part))
		if parseErr != nil || qty < 1 || qty > 10000 {
			return sdk.Error("单箱数量格式无效或超出上限")
		}
		sum += qty
	}
	if sum != expectedTotal {
		return sdk.Error("分箱累计总数与预期总件数不一致")
	}

	// 写入已核验状态并发送批次核验事件
	stateVal := "VERIFIED:" + strconv.Itoa(expectedCount) + ":" + strconv.Itoa(sum)
	if err := sdk.Instance.PutState(name, id, stateVal); err != nil {
		return sdk.Error("保存批次核验结果失败")
	}
	sdk.Instance.EmitEvent("batch_total_verified", []string{id, strconv.Itoa(expectedCount), strconv.Itoa(sum)})
	return sdk.Success([]byte(stateVal))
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
