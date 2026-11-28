// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：会员注册与账户冻结。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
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

const name = "fixture_gem_membership"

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
	// 读取操作类型并清理首尾空白
	action := strings.TrimSpace(string(args["action"]))
	rawState, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("读取会员状态失败")
	}

	switch action {
	case "enroll":
		// 仅允许尚未注册的空白记录执行注册
		if rawState != "" {
			return sdk.Error("会员记录已存在")
		}
		tier := strings.TrimSpace(string(args["tier"]))
		if tier != "basic" && tier != "silver" && tier != "gold" {
			return sdk.Error("无效的会员等级")
		}
		quotaStr := strings.TrimSpace(string(args["quota"]))
		quota, parseErr := strconv.Atoi(quotaStr)
		if parseErr != nil || quota < 1 || quota > 1000 {
			return sdk.Error("会员配额超出有效范围")
		}
		nextState := "ACTIVE|" + tier + "|" + strconv.Itoa(quota)
		if putErr := sdk.Instance.PutState(name, id, nextState); putErr != nil {
			return sdk.Error("保存会员注册状态失败")
		}
		sdk.Instance.EmitEvent("member_enrolled", []string{id, tier, strconv.Itoa(quota)})
		return sdk.Success([]byte(nextState))

	case "suspend":
		// 仅允许处于正常激活状态的会员执行冻结
		parts := strings.Split(rawState, "|")
		if len(parts) != 3 || parts[0] != "ACTIVE" {
			return sdk.Error("当前状态不允许冻结")
		}
		reason := strings.TrimSpace(string(args["reason"]))
		if reason == "" || len(reason) > 64 || strings.Contains(reason, "|") {
			return sdk.Error("冻结原因格式无效")
		}
		nextState := "SUSPENDED|" + parts[1] + "|" + parts[2] + "|" + reason
		if putErr := sdk.Instance.PutState(name, id, nextState); putErr != nil {
			return sdk.Error("更新会员冻结状态失败")
		}
		sdk.Instance.EmitEvent("member_suspended", []string{id, reason})
		return sdk.Success([]byte(nextState))

	default:
		return sdk.Error("不支持的会员操作")
	}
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
