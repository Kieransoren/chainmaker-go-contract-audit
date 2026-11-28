// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：选民唯一选票记录核验与登记。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
package main

import (
	"errors"
	"log"
	"strings"
	"unicode"

	"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sandbox"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)

const name = "fixture_gem_ballot"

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
	// 检查当前选民标识符是否已存在投票记录，确保一人一票
	existingVote, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("查询选票状态失败")
	}
	if existingVote != "" {
		return sdk.Error("该选民已完成投票，不可重复提交")
	}

	proposal := strings.TrimSpace(string(args["proposal"]))
	choice := strings.ToUpper(strings.TrimSpace(string(args["choice"])))
	if len(proposal) < 3 || len(proposal) > 32 {
		return sdk.Error("议案编号长度须在3至32个字符之间")
	}

	// 校验议案编号仅由字母、数字或连字符组成
	for _, r := range proposal {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' {
			return sdk.Error("议案编号包含非法字符")
		}
	}

	// 严格限定表决选项枚举范围
	if choice != "YES" && choice != "NO" && choice != "ABSTAIN" {
		return sdk.Error("表决选项须为YES、NO或ABSTAIN")
	}

	ballotRecord := proposal + "=" + choice
	if err := sdk.Instance.PutState(name, id, ballotRecord); err != nil {
		return sdk.Error("写入选票记录失败")
	}
	sdk.Instance.EmitEvent("ballot_cast", []string{id, proposal, choice})
	return sdk.Success([]byte(ballotRecord))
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
