// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：传感器合格读数筛选与均值归档。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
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

const name = "fixture_gem_metrics"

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
	// 仅允许空白或PENDING状态的监测批次执行合格读数归档
	curState, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("读取监测记录状态失败")
	}
	if curState != "" && curState != "PENDING" {
		return sdk.Error("监测记录已归档，不可重复写入")
	}

	rawSamples := strings.TrimSpace(string(args["readings"]))
	if rawSamples == "" {
		return sdk.Error("读数列表参数不能为空")
	}
	samples := strings.Split(rawSamples, ";")
	if len(samples) < 3 || len(samples) > 25 {
		return sdk.Error("单批采样条数须在3至25条之间")
	}

	// 逐条解析原始读数并统计处于合格区间[20, 80]内的指标
	qualifiedCount := 0
	qualifiedSum := 0
	for _, item := range samples {
		val, parseErr := strconv.Atoi(strings.TrimSpace(item))
		if parseErr != nil || val < 0 || val > 1000 {
			return sdk.Error("存在格式无效或超出量程的读数")
		}
		if val >= 20 && val <= 80 {
			qualifiedCount++
			qualifiedSum += val
		}
	}
	if qualifiedCount == 0 {
		return sdk.Error("当前批次无合格读数，不予归档")
	}

	avgReading := qualifiedSum / qualifiedCount
	archivedVal := "ARCHIVED:" + strconv.Itoa(qualifiedCount) + ":" + strconv.Itoa(avgReading)
	if err := sdk.Instance.PutState(name, id, archivedVal); err != nil {
		return sdk.Error("归档合格监测指标失败")
	}
	sdk.Instance.EmitEvent("metrics_recorded", []string{id, strconv.Itoa(qualifiedCount), strconv.Itoa(avgReading)})
	return sdk.Success([]byte(archivedVal))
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
