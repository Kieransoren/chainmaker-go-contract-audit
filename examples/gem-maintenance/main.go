// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：运维工单阶梯推进。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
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

const name = "fixture_gem_maintenance"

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
	// 获取目标阶段与当前工单记录
	nextStage := strings.TrimSpace(string(args["stage"]))
	ticketRaw, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("读取运维工单失败")
	}

	var nextRecord string
	switch nextStage {
	case "NEW":
		// 新建工单要求当前记录为空并校验优先级范围
		if ticketRaw != "" {
			return sdk.Error("工单已存在，不可重复新建")
		}
		prio, pErr := strconv.Atoi(strings.TrimSpace(string(args["priority"])))
		if pErr != nil || prio < 1 || prio > 4 {
			return sdk.Error("工单优先级须在1至4之间")
		}
		nextRecord = "NEW|" + strconv.Itoa(prio) + "|-|0"

	case "ASSIGNED":
		// 派单要求前置阶段严格为 NEW
		cols := strings.Split(ticketRaw, "|")
		if len(cols) != 4 || cols[0] != "NEW" {
			return sdk.Error("工单须处于新建状态方可派单")
		}
		tech := strings.TrimSpace(string(args["technician"]))
		techLen := utf8.RuneCountInString(tech)
		if techLen < 2 || techLen > 20 || strings.Contains(tech, "|") {
			return sdk.Error("处理人标识不合法")
		}
		nextRecord = "ASSIGNED|" + cols[1] + "|" + tech + "|0"

	case "RESOLVED":
		// 解决工单要求前置阶段为 ASSIGNED 且填报有界处理时长
		cols := strings.Split(ticketRaw, "|")
		if len(cols) != 4 || cols[0] != "ASSIGNED" {
			return sdk.Error("工单须处于已派单状态方可标记解决")
		}
		minutes, mErr := strconv.Atoi(strings.TrimSpace(string(args["minutes"])))
		if mErr != nil || minutes < 5 || minutes > 2880 {
			return sdk.Error("处理时长须在5至2880分钟之间")
		}
		nextRecord = "RESOLVED|" + cols[1] + "|" + cols[2] + "|" + strconv.Itoa(minutes)

	case "CLOSED":
		// 关单要求前置阶段为 RESOLVED 且具备明确确认标记
		cols := strings.Split(ticketRaw, "|")
		if len(cols) != 4 || cols[0] != "RESOLVED" {
			return sdk.Error("工单须处于已解决状态方可关闭")
		}
		if strings.TrimSpace(string(args["confirm"])) != "CONFIRMED" {
			return sdk.Error("缺少有效的关单确认标记")
		}
		nextRecord = "CLOSED|" + cols[1] + "|" + cols[2] + "|" + cols[3]

	default:
		return sdk.Error("无效的工单目标阶段")
	}

	if putErr := sdk.Instance.PutState(name, id, nextRecord); putErr != nil {
		return sdk.Error("写入工单状态失败")
	}
	sdk.Instance.EmitEvent("ticket_progressed", []string{id, nextStage})
	return sdk.Success([]byte(nextRecord))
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
