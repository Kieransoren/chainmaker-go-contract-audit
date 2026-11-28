// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：停车场车位有界占用计数。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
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

const name = "fixture_gem_parking"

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
	// 解析车场操作指令与车位数参数
	op := strings.TrimSpace(string(args["op"]))
	countStr := strings.TrimSpace(string(args["count"]))
	count, err := strconv.Atoi(countStr)
	if err != nil {
		return sdk.Error("invalid count integer")
	}

	// 读取当前车场占用与总容量记录
	raw, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("failed to read parking counter")
	}

	var occupied int
	var capacity int
	if raw == "" {
		// 未初始化时仅允许设定总车位容量
		if op != "init" {
			return sdk.Error("parking lot not initialized")
		}
		if count < 10 || count > 5000 {
			return sdk.Error("initial capacity out of bounds")
		}
		occupied = 0
		capacity = count
	} else {
		if op == "init" {
			return sdk.Error("parking lot already initialized")
		}
		parts := strings.Split(raw, "/")
		if len(parts) != 2 {
			return sdk.Error("corrupted parking state")
		}
		occupied, err = strconv.Atoi(parts[0])
		if err != nil {
			return sdk.Error("invalid occupied value")
		}
		capacity, err = strconv.Atoi(parts[1])
		if err != nil || capacity < 10 || capacity > 5000 || occupied < 0 || occupied > capacity {
			return sdk.Error("stored parking bounds invalid")
		}
		if count < 1 || count > 20 {
			return sdk.Error("single movement count out of bounds")
		}
		switch op {
		case "enter":
			if occupied+count > capacity {
				return sdk.Error("insufficient available parking spaces")
			}
			occupied = occupied + count
		case "exit":
			if occupied < count {
				return sdk.Error("exit count exceeds occupied spaces")
			}
			occupied = occupied - count
		default:
			return sdk.Error("unsupported parking operation")
		}
	}

	// 保存更新后的车位占用数据并返回剩余空位数
	nextVal := strconv.Itoa(occupied) + "/" + strconv.Itoa(capacity)
	if err := sdk.Instance.PutState(name, id, nextVal); err != nil {
		return sdk.Error("failed to update parking state")
	}
	remaining := strconv.Itoa(capacity - occupied)
	sdk.Instance.EmitEvent("parking_updated", []string{id, op, remaining})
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
