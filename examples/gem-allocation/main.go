// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：仓储可用库存有界调拨预留。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
package main

import (
	"encoding/json"
	"errors"
	"log"
	"strconv"
	"strings"

	"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sandbox"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)

const name = "fixture_gem_allocation"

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
	// 定义仓位库存结构，用于确定性序列化存储
	type warehouseSlot struct {
		Available int    `json:"available"`
		Reserved  int    `json:"reserved"`
		Status    string `json:"status"`
	}

	rawQty := strings.TrimSpace(string(args["request_qty"]))
	reqQty, err := strconv.Atoi(rawQty)
	if err != nil || reqQty < 1 || reqQty > 5000 {
		return sdk.Error("调拨申请数量须为1至5000之间的整数")
	}

	// 获取当前仓位状态，仅允许在OPEN状态下扣减可用库存
	rawState, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("读取仓位状态失败")
	}
	if rawState == "" {
		return sdk.Error("仓位未初始化，无法执行调拨")
	}

	var slot warehouseSlot
	if err := json.Unmarshal([]byte(rawState), &slot); err != nil {
		return sdk.Error("解析仓位状态数据失败")
	}
	if slot.Status != "OPEN" {
		return sdk.Error("当前仓位状态不允许继续调拨")
	}
	if slot.Available < reqQty || slot.Available > 1000000 || slot.Reserved < 0 {
		return sdk.Error("可用库存不足或库存基数越界")
	}
	if slot.Reserved > 1000000-reqQty {
		return sdk.Error("预留库存累计超出仓位容量上限")
	}

	// 更新可用与预留额度，耗尽时切换状态标签
	slot.Available -= reqQty
	slot.Reserved += reqQty
	if slot.Available == 0 {
		slot.Status = "DEPLETED"
	}

	encoded, err := json.Marshal(slot)
	if err != nil {
		return sdk.Error("序列化仓位状态失败")
	}
	if err := sdk.Instance.PutState(name, id, string(encoded)); err != nil {
		return sdk.Error("写入仓位调拨状态失败")
	}
	sdk.Instance.EmitEvent("stock_allocated", []string{id, strconv.Itoa(reqQty), strconv.Itoa(slot.Available), slot.Status})
	return sdk.Success(encoded)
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
