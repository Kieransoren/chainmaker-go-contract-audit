// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：公益捐赠收据限额与累计核算。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
package main

import (
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"

	"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sandbox"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)

const name = "fixture_gem_donation"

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
	// 校验公益项目类别与单笔捐赠分值
	program := strings.TrimSpace(string(args["program"]))
	if program != "EDU" && program != "MED" && program != "RELIEF" {
		return sdk.Error("invalid donation program")
	}

	amountStr := strings.TrimSpace(string(args["cents"]))
	cents, err := strconv.ParseInt(amountStr, 10, 64)
	if err != nil || cents < 100 || cents > 5000000 {
		return sdk.Error("single donation amount out of bounds")
	}

	// 读取捐赠通道累计状态
	raw, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("failed to read donation ledger")
	}

	count := 0
	totalCents := int64(0)
	if raw != "" {
		parts := strings.Split(raw, ":")
		if len(parts) != 3 {
			return sdk.Error("malformed donation state")
		}
		if parts[0] != program {
			return sdk.Error("program mismatch for existing donation record")
		}
		count, err = strconv.Atoi(parts[1])
		if err != nil || count < 1 || count >= 200 {
			return sdk.Error("donation count limit exceeded or invalid")
		}
		totalCents, err = strconv.ParseInt(parts[2], 10, 64)
		if err != nil || totalCents < 100 || totalCents > 50000000 {
			return sdk.Error("stored donation total out of bounds")
		}
	}

	// 有界累加笔数与总额
	if totalCents > 50000000-cents {
		return sdk.Error("cumulative donation cap exceeded")
	}
	newCount := count + 1
	newTotal := totalCents + cents

	// 写入最新累计收据摘要
	updated := fmt.Sprintf("%s:%d:%d", program, newCount, newTotal)
	if err := sdk.Instance.PutState(name, id, updated); err != nil {
		return sdk.Error("failed to update donation ledger")
	}
	sdk.Instance.EmitEvent("donation_recorded", []string{id, program, strconv.FormatInt(cents, 10)})
	return sdk.Success([]byte(updated))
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
