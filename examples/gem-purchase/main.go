// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：采购订单幂等提交校验。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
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

const name = "fixture_gem_purchase"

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
	// 解析并校验幂等令牌与物料编码
	token := strings.TrimSpace(string(args["token"]))
	sku := strings.TrimSpace(string(args["sku"]))
	if len(token) < 6 || len(token) > 32 || len(sku) < 3 || len(sku) > 24 {
		return sdk.Error("invalid token or sku length")
	}
	for _, r := range token {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
			return sdk.Error("invalid character in token")
		}
	}
	for _, r := range sku {
		if !((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-') {
			return sdk.Error("invalid character in sku")
		}
	}

	// 解析采购数量与单价并执行有界总价计算
	qtyStr := strings.TrimSpace(string(args["qty"]))
	qty, err := strconv.Atoi(qtyStr)
	if err != nil || qty < 1 || qty > 1000 {
		return sdk.Error("invalid purchase quantity")
	}
	priceStr := strings.TrimSpace(string(args["unit_price"]))
	unitPrice, err := strconv.Atoi(priceStr)
	if err != nil || unitPrice < 1 || unitPrice > 100000 {
		return sdk.Error("invalid unit price")
	}
	total := qty * unitPrice
	canonical := token + "|" + sku + "|" + strconv.Itoa(qty) + "|" + strconv.Itoa(total)

	// 查询既有订单实现幂等重放或冲突拦截
	existing, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("failed to query purchase order")
	}
	if existing != "" {
		if existing == canonical {
			// 幂等重放直接返回既有确认结果，不重复写状态
			return sdk.Success([]byte("REPLAY|" + existing))
		}
		return sdk.Error("idempotency conflict with existing purchase order")
	}

	// 首次提交写入采购订单状态
	if err := sdk.Instance.PutState(name, id, canonical); err != nil {
		return sdk.Error("failed to persist purchase order")
	}
	sdk.Instance.EmitEvent("purchase_committed", []string{id, sku, strconv.Itoa(total)})
	return sdk.Success([]byte("CREATED|" + canonical))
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
