// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：时段预约占用与释放。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
package main

import (
	"errors"
	"log"
	"strconv"
	"strings"
	"unicode/utf8"

	"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sandbox"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)

const name = "fixture_gem_reservation"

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
	// 校验预约动作与申请人标识长度
	intent := strings.TrimSpace(string(args["intent"]))
	holder := strings.TrimSpace(string(args["holder"]))
	holderLen := utf8.RuneCountInString(holder)
	if holderLen < 3 || holderLen > 24 || strings.Contains(holder, "|") {
		return sdk.Error("预约人标识长度或字符不合规")
	}

	slotState, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("读取时段状态失败")
	}

	if intent == "reserve" {
		seatsRaw := strings.TrimSpace(string(args["seats"]))
		seats, seatErr := strconv.Atoi(seatsRaw)
		if seatErr != nil || seats < 1 || seats > 8 {
			return sdk.Error("预约席位数须在1至8之间")
		}
		// 仅空闲时段或首次启用时段可被预约，并限制累计预约轮次上限
		cycle := 0
		if slotState != "" {
			parts := strings.Split(slotState, "|")
			if len(parts) != 2 || parts[0] != "FREE" {
				return sdk.Error("当前时段已被占用")
			}
			parsedCycle, cycErr := strconv.Atoi(parts[1])
			if cycErr != nil || parsedCycle < 0 || parsedCycle >= 999 {
				return sdk.Error("时段轮次计数无效或已达上限")
			}
			cycle = parsedCycle
		}
		nextCycleStr := strconv.Itoa(cycle + 1)
		nextVal := "HELD|" + holder + "|" + strconv.Itoa(seats) + "|" + nextCycleStr
		if putErr := sdk.Instance.PutState(name, id, nextVal); putErr != nil {
			return sdk.Error("写入时段预约状态失败")
		}
		sdk.Instance.EmitEvent("slot_reserved", []string{id, holder, nextCycleStr})
		return sdk.Success([]byte(nextVal))
	}

	if intent == "release" {
		// 仅已占用时段可由原预约持有人释放回空闲状态
		parts := strings.Split(slotState, "|")
		if len(parts) != 4 || parts[0] != "HELD" {
			return sdk.Error("当前时段未处于占用状态")
		}
		if parts[1] != holder {
			return sdk.Error("预约持有人不匹配，无法释放")
		}
		cycleNum, cycErr := strconv.Atoi(parts[3])
		if cycErr != nil || cycleNum < 1 || cycleNum > 1000 {
			return sdk.Error("时段轮次数据异常")
		}
		nextVal := "FREE|" + strconv.Itoa(cycleNum)
		if putErr := sdk.Instance.PutState(name, id, nextVal); putErr != nil {
			return sdk.Error("写入时段释放状态失败")
		}
		sdk.Instance.EmitEvent("slot_released", []string{id, holder, strconv.Itoa(cycleNum)})
		return sdk.Success([]byte(nextVal))
	}

	return sdk.Error("不支持的时段预约指令")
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
