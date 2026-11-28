// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：供应商批次不可变收货登记。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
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

const name = "fixture_gem_lot"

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
	// 检查批次记录是否已存在，确保收货单不可篡改
	existing, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("failed to read lot state")
	}
	if existing != "" {
		return sdk.Error("supplier lot receipt already recorded")
	}

	// 校验供应商编号与批次质量等级
	supplier := strings.TrimSpace(string(args["supplier"]))
	if len(supplier) < 4 || len(supplier) > 20 {
		return sdk.Error("invalid supplier identifier")
	}
	for _, r := range supplier {
		if !((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
			return sdk.Error("invalid supplier character")
		}
	}

	grade := strings.TrimSpace(string(args["grade"]))
	if grade != "A" && grade != "B" && grade != "C" {
		return sdk.Error("unsupported lot quality grade")
	}

	// 校验收货件数有界范围
	unitsRaw := strings.TrimSpace(string(args["units"]))
	units, err := strconv.Atoi(unitsRaw)
	if err != nil || units < 1 || units > 50000 {
		return sdk.Error("lot units out of allowed bounds")
	}

	// 持久化不可变收货记录
	record := supplier + "|" + grade + "|" + strconv.Itoa(units)
	if err := sdk.Instance.PutState(name, id, record); err != nil {
		return sdk.Error("failed to store lot receipt")
	}
	sdk.Instance.EmitEvent("lot_registered", []string{id, supplier, grade, strconv.Itoa(units)})
	return sdk.Success([]byte(record))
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
