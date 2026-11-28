// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：标签SHA256指纹核验与存证。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"strings"

	"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sandbox"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)

const name = "fixture_gem_digest"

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
	// 读取待核验标签文本与用户提交的十六进制摘要
	label := strings.TrimSpace(string(args["label"]))
	suppliedHex := strings.ToLower(strings.TrimSpace(string(args["sha256_hex"])))
	if label == "" || len(label) > 128 || strings.Contains(label, "#") {
		return sdk.Error("invalid label input")
	}
	if len(suppliedHex) != 64 {
		return sdk.Error("invalid sha256 hex length")
	}
	if _, decErr := hex.DecodeString(suppliedHex); decErr != nil {
		return sdk.Error("malformed hex digest")
	}
	// 计算标签的确定性 SHA256 指纹并与输入比对
	digest := sha256.Sum256([]byte(label))
	computedHex := hex.EncodeToString(digest[:])
	if computedHex != suppliedHex {
		return sdk.Error("digest mismatch")
	}
	// 仅在记录尚未存证时写入核验结果
	existing, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("failed to read digest state")
	}
	if existing != "" {
		return sdk.Error("digest record already exists")
	}
	entry := label + "#" + computedHex
	if err := sdk.Instance.PutState(name, id, entry); err != nil {
		return sdk.Error("failed to save verified digest")
	}
	return sdk.Success([]byte(computedHex))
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
