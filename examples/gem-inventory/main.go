// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：物料盘点数量上下限截断规整。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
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

const name = "fixture_gem_inventory"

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
	// 文档化安全库存下限为10，最大库容上限为500
	const minStock = 10
	const maxStock = 500

	existing, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("查询物料库存状态失败")
	}
	if strings.HasSuffix(existing, "|LOCKED") {
		return sdk.Error("物料台账已锁定，禁止调整数量")
	}

	rawInput := strings.TrimSpace(string(args["reported_qty"]))
	if rawInput == "" {
		return sdk.Error("缺少申报盘点数量参数")
	}
	reported, err := strconv.Atoi(rawInput)
	if err != nil || reported < -10000 || reported > 10000 {
		return sdk.Error("申报盘点数量格式错误或超出可受理范围")
	}

	// 按规定最小与最大阈值截断并记录调整分类
	clamped := reported
	boundTag := "WITHIN_RANGE"
	if reported < minStock {
		clamped = minStock
		boundTag = "CLAMPED_MIN"
	} else if reported > maxStock {
		clamped = maxStock
		boundTag = "CLAMPED_MAX"
	}

	// 组装规整后的库存状态并完成单次持久化
	record := fmt.Sprintf("%d|%s", clamped, boundTag)
	if err := sdk.Instance.PutState(name, id, record); err != nil {
		return sdk.Error("保存物料规整库存失败")
	}
	sdk.Instance.EmitEvent("inventory_clamped", []string{id, strconv.Itoa(clamped), boundTag})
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
