// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：书店库存盘点核查。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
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

const name = "fixture_gem_bookstock"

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
	// 解析实盘清点数量并限制合理上下界
	countedRaw := strings.TrimSpace(string(args["counted_qty"]))
	countedQty, parseErr := strconv.Atoi(countedRaw)
	if parseErr != nil || countedQty < 0 || countedQty > 50000 {
		return sdk.Error("实盘库存数量无效")
	}

	record, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("查询图书库存记录失败")
	}

	// 仅允许处于待盘点状态的书目执行核查确认
	parts := strings.Split(record, "|")
	if len(parts) != 3 || parts[0] != "UNCHECKED" || parts[1] == "" {
		return sdk.Error("书目记录不存在或已完成盘点")
	}

	bookQty, bookErr := strconv.Atoi(parts[2])
	if bookErr != nil || bookQty < 0 || bookQty > 50000 {
		return sdk.Error("账面库存数据异常")
	}

	// 计算有界盘点盈亏差值并归类盘点结果
	diff := countedQty - bookQty
	statusTag := "MATCHED"
	if diff < 0 {
		statusTag = "SHORTAGE"
	} else if diff > 0 {
		statusTag = "SURPLUS"
	}

	updated := statusTag + "|" + parts[1] + "|" + strconv.Itoa(countedQty) + "|" + strconv.Itoa(diff)
	if putErr := sdk.Instance.PutState(name, id, updated); putErr != nil {
		return sdk.Error("保存库存盘点结果失败")
	}
	sdk.Instance.EmitEvent("stock_checked", []string{id, parts[1], statusTag, strconv.Itoa(diff)})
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
