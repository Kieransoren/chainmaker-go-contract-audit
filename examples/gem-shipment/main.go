// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：货运单状态顺序流转。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
package main

import (
	"errors"
	"log"
	"strings"

	"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sandbox"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)

const name = "fixture_gem_shipment"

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
	// 解析货运操作类型与当前站点编码
	action := strings.TrimSpace(string(args["action"]))
	hub := strings.TrimSpace(string(args["hub"]))
	if len(hub) < 3 || len(hub) > 16 {
		return sdk.Error("invalid hub code length")
	}
	for _, r := range hub {
		if !((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-') {
			return sdk.Error("invalid hub code character")
		}
	}

	// 读取当前货运单状态
	raw, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("failed to read shipment state")
	}

	var nextStatus string
	if raw == "" {
		// 初始状态仅允许创建运单
		if action != "create" {
			return sdk.Error("shipment does not exist")
		}
		nextStatus = "CREATED"
	} else {
		parts := strings.Split(raw, "|")
		if len(parts) != 2 {
			return sdk.Error("corrupted shipment state")
		}
		curStatus := parts[0]
		lastHub := parts[1]
		switch curStatus {
		case "CREATED":
			if action != "dispatch" {
				return sdk.Error("only dispatch allowed from CREATED")
			}
			nextStatus = "IN_TRANSIT"
		case "IN_TRANSIT":
			if action != "deliver" {
				return sdk.Error("only deliver allowed from IN_TRANSIT")
			}
			if hub == lastHub {
				return sdk.Error("destination hub must differ from origin hub")
			}
			nextStatus = "DELIVERED"
		case "DELIVERED":
			return sdk.Error("shipment already delivered")
		default:
			return sdk.Error("unknown shipment status")
		}
	}

	// 写入更新后的运单状态并发送事件
	nextVal := nextStatus + "|" + hub
	if err := sdk.Instance.PutState(name, id, nextVal); err != nil {
		return sdk.Error("failed to write shipment state")
	}
	sdk.Instance.EmitEvent("shipment_transition", []string{id, nextStatus, hub})
	return sdk.Success([]byte(nextVal))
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
