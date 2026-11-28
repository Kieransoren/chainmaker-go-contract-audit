// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：设施温控记录写入与审计事件发布。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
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

const name = "fixture_gem_facilities"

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
	// 解析巡检区域与摄氏温度读数
	zone := strings.TrimSpace(string(args["zone"]))
	if zone != "north" && zone != "south" && zone != "east" && zone != "west" {
		return sdk.Error("unsupported facility zone")
	}
	tempRaw := strings.TrimSpace(string(args["celsius"]))
	celsius, convErr := strconv.Atoi(tempRaw)
	if convErr != nil || celsius < -40 || celsius > 85 {
		return sdk.Error("temperature out of allowed range")
	}
	// 检查当前设施记录状态，封存记录禁止覆盖且忽略相同读数写入
	prevRecord, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("failed to read facility state")
	}
	if prevRecord == "SEALED" {
		return sdk.Error("facility record is sealed")
	}
	normalizedTemp := strconv.Itoa(celsius)
	nextRecord := zone + ":" + normalizedTemp
	if prevRecord == nextRecord {
		return sdk.Error("duplicate facility reading")
	}
	// 状态写入成功后再触发审计事件
	if err := sdk.Instance.PutState(name, id, nextRecord); err != nil {
		return sdk.Error("failed to write facility state")
	}
	sdk.Instance.EmitEvent("facility_audit", []string{id, zone, normalizedTemp})
	return sdk.Success([]byte(nextRecord))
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
