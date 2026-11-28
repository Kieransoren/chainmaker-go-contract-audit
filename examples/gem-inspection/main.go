// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：设备巡检轮次与读数归档。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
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

const name = "fixture_gem_inspection"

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
	// 定义设备巡检账本记录结构
	type inspectionState struct {
		Seq     int    `json:"seq"`
		Reading int    `json:"reading"`
		Status  string `json:"status"`
	}

	// 读取既有巡检记录
	raw, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("failed to read inspection record")
	}

	var st inspectionState
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &st); err != nil {
			return sdk.Error("invalid stored inspection json")
		}
		if st.Seq < 1 || st.Seq >= 10000 {
			return sdk.Error("inspection sequence limit reached")
		}
		if st.Status == "RETIRED" {
			return sdk.Error("retired equipment cannot be inspected")
		}
	}

	// 解析传感器读数与退役标记
	readingStr := strings.TrimSpace(string(args["reading"]))
	reading, err := strconv.Atoi(readingStr)
	if err != nil || reading < 0 || reading > 600 {
		return sdk.Error("sensor reading out of valid range")
	}
	retireFlag := strings.TrimSpace(string(args["retire"]))
	clearance := strings.TrimSpace(string(args["clearance"]))

	// 计算目标巡检状态
	var nextStatus string
	if retireFlag == "true" {
		nextStatus = "RETIRED"
	} else if st.Status == "LOCKED" {
		if clearance != "cleared" || reading > 400 || reading < 20 {
			return sdk.Error("locked equipment requires clearance and normal reading")
		}
		nextStatus = "NORMAL"
	} else if reading < 20 || reading > 400 {
		if st.Status == "RECHECK" {
			nextStatus = "LOCKED"
		} else {
			nextStatus = "RECHECK"
		}
	} else {
		nextStatus = "NORMAL"
	}

	st.Seq = st.Seq + 1
	st.Reading = reading
	st.Status = nextStatus

	// 序列化并执行单次状态保存
	encoded, err := json.Marshal(st)
	if err != nil {
		return sdk.Error("failed to encode inspection record")
	}
	if err := sdk.Instance.PutState(name, id, string(encoded)); err != nil {
		return sdk.Error("failed to save inspection record")
	}
	sdk.Instance.EmitEvent("equipment_inspected", []string{id, strconv.Itoa(st.Seq), nextStatus})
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
