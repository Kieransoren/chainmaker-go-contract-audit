// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：许可证有效期单调延期。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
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

const name = "fixture_gem_license"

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
	// 读取操作类型并查询现有许可证到期天数
	op := strings.TrimSpace(string(args["op"]))
	curVal, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("failed to query license expiry")
	}
	const maxExpiryDay int64 = 365000
	var nextDay int64
	if curVal == "" {
		// 初始签发：要求初始化操作并校验基础到期天数范围
		if op != "init" {
			return sdk.Error("license must be initialized first")
		}
		baseRaw := strings.TrimSpace(string(args["base_day"]))
		baseDay, parseErr := strconv.ParseInt(baseRaw, 10, 64)
		if parseErr != nil || baseDay < 1 || baseDay > 100000 {
			return sdk.Error("invalid initial expiry day")
		}
		nextDay = baseDay
	} else {
		// 单调延期：要求延期操作且新增天数严格为正并受上界约束
		if op != "extend" {
			return sdk.Error("existing license only supports extend")
		}
		curDay, curErr := strconv.ParseInt(curVal, 10, 64)
		if curErr != nil || curDay < 1 || curDay >= maxExpiryDay {
			return sdk.Error("corrupted or saturated license state")
		}
		addRaw := strings.TrimSpace(string(args["add_days"]))
		addDays, addErr := strconv.ParseInt(addRaw, 10, 64)
		if addErr != nil || addDays < 1 || addDays > 365 {
			return sdk.Error("invalid extension days")
		}
		if curDay > maxExpiryDay-addDays {
			return sdk.Error("expiry extension exceeds upper bound")
		}
		nextDay = curDay + addDays
	}
	nextStr := strconv.FormatInt(nextDay, 10)
	if err := sdk.Instance.PutState(name, id, nextStr); err != nil {
		return sdk.Error("failed to persist license expiry")
	}
	return sdk.Success([]byte(nextStr))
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
