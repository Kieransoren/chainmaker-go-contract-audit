// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：采购单有序审批状态推进。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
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

const name = "fixture_gem_procurement"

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
	// 读取采购审批步骤与账本当前采购单状态
	step := strings.TrimSpace(string(args["step"]))
	curRecord, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("failed to read procurement state")
	}
	const maxBudget uint64 = 1000000
	var nextRecord string
	if curRecord == "" {
		// 新建采购单：仅允许提交动作并校验有界采购金额
		if step != "submit" {
			return sdk.Error("new procurement must start with submit")
		}
		amtRaw := strings.TrimSpace(string(args["amount"]))
		amt, parseErr := strconv.ParseUint(amtRaw, 10, 64)
		if parseErr != nil || amt < 1 || amt > maxBudget {
			return sdk.Error("invalid procurement amount")
		}
		nextRecord = "SUBMITTED:" + strconv.FormatUint(amt, 10)
	} else {
		// 推进已有采购单：校验存储格式并按固定审批序流转
		parts := strings.SplitN(curRecord, ":", 2)
		if len(parts) != 2 {
			return sdk.Error("malformed procurement state")
		}
		amt, parseErr := strconv.ParseUint(parts[1], 10, 64)
		if parseErr != nil || amt < 1 || amt > maxBudget {
			return sdk.Error("stored procurement amount out of bounds")
		}
		amtText := strconv.FormatUint(amt, 10)
		if parts[0] == "SUBMITTED" && step == "review" {
			nextRecord = "REVIEWED:" + amtText
		} else if parts[0] == "REVIEWED" && step == "approve" {
			nextRecord = "APPROVED:" + amtText
		} else {
			return sdk.Error("disallowed procurement state transition")
		}
	}
	if err := sdk.Instance.PutState(name, id, nextRecord); err != nil {
		return sdk.Error("failed to update procurement state")
	}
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
