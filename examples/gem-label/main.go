// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：样本标签命名空间校验与登记。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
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

const name = "fixture_gem_label"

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
	// 读取并清理样本标签前缀与标签名参数
	prefix := strings.TrimSpace(string(args["prefix"]))
	tag := strings.TrimSpace(string(args["tag"]))
	if prefix != "bio" && prefix != "chem" && prefix != "env" {
		return sdk.Error("invalid label namespace prefix")
	}
	if len(tag) < 2 || len(tag) > 24 {
		return sdk.Error("invalid tag length")
	}
	// 校验标签名仅包含小写字母、数字或内部连字符
	for i, r := range tag {
		if r == '-' {
			if i == 0 || i == len(tag)-1 {
				return sdk.Error("invalid hyphen position in tag")
			}
			continue
		}
		if !unicode.IsLower(r) && !unicode.IsDigit(r) {
			return sdk.Error("unsupported character in tag")
		}
	}
	// 查询当前记录状态，仅允许对未绑定记录执行初始化写入
	existing, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("failed to read label state")
	}
	if existing != "" {
		return sdk.Error("label already bound for record")
	}
	fullLabel := prefix + ":" + tag
	if err := sdk.Instance.PutState(name, id, fullLabel); err != nil {
		return sdk.Error("failed to store label state")
	}
	return sdk.Success([]byte(fullLabel))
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
