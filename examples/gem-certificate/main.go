// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：凭证激活与单向吊销。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
package main

import (
	"encoding/hex"
	"errors"
	"log"
	"strconv"
	"strings"

	"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sandbox"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)

const name = "fixture_gem_certificate"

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
	// 解析操作模式与固定长度十六进制摘要
	mode := strings.TrimSpace(string(args["mode"]))
	digest := strings.TrimSpace(string(args["digest"]))
	if len(digest) != 64 || strings.ToLower(digest) != digest {
		return sdk.Error("凭证摘要必须为64位小写十六进制字符")
	}
	decoded, hexErr := hex.DecodeString(digest)
	if hexErr != nil || len(decoded) != 32 {
		return sdk.Error("凭证摘要十六进制解码失败")
	}

	current, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("读取凭证状态失败")
	}

	if mode == "activate" {
		// 仅未初始化的凭证记录允许激活
		if current != "" {
			return sdk.Error("凭证已被占用或已激活")
		}
		verStr := strings.TrimSpace(string(args["version"]))
		ver, verErr := strconv.Atoi(verStr)
		if verErr != nil || ver < 1 || ver > 10 {
			return sdk.Error("凭证版本号须在1至10之间")
		}
		nextVal := "VALID:" + strconv.Itoa(ver) + ":" + digest
		if putErr := sdk.Instance.PutState(name, id, nextVal); putErr != nil {
			return sdk.Error("写入凭证激活状态失败")
		}
		sdk.Instance.EmitEvent("cert_activated", []string{id, strconv.Itoa(ver)})
		return sdk.Success([]byte("VALID"))
	}

	if mode == "revoke" {
		// 仅有效状态的凭证允许吊销，且须匹配原摘要
		fields := strings.Split(current, ":")
		if len(fields) != 3 || fields[0] != "VALID" {
			return sdk.Error("凭证不处于可吊销状态")
		}
		if fields[2] != digest {
			return sdk.Error("凭证摘要核对不一致")
		}
		nextVal := "REVOKED:" + fields[1] + ":" + fields[2]
		if putErr := sdk.Instance.PutState(name, id, nextVal); putErr != nil {
			return sdk.Error("写入凭证吊销状态失败")
		}
		sdk.Instance.EmitEvent("cert_revoked", []string{id, fields[1]})
		return sdk.Success([]byte("REVOKED"))
	}

	return sdk.Error("未知的凭证管理模式")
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
