// SYNTHETIC_ENGINEERING_FIXTURE
// 合成业务示例：培训课程学分有界累加登记。业务逻辑由 Gemini 生成，宿主提供长安链接口及授权入口。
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

const name = "fixture_gem_credits"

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
	// 解析课程编号与本次申报学分
	courseCode := strings.TrimSpace(string(args["course_code"]))
	rawCredit := strings.TrimSpace(string(args["credit"]))
	if len(courseCode) < 2 || len(courseCode) > 24 || strings.Contains(courseCode, ":") {
		return sdk.Error("课程编号长度或格式不合法")
	}
	addedCredit, err := strconv.Atoi(rawCredit)
	if err != nil || addedCredit < 1 || addedCredit > 10 {
		return sdk.Error("单门课程学分须在1至10之间")
	}

	// 读取当前学分档案状态，格式为 累计学分:已完成门数
	existing, err := sdk.Instance.GetState(name, id)
	if err != nil {
		return sdk.Error("读取学分档案失败")
	}

	totalCredits := 0
	courseCount := 0
	if existing != "" {
		fields := strings.Split(existing, ":")
		if len(fields) != 2 {
			return sdk.Error("既有学分档案格式异常")
		}
		totalCredits, err = strconv.Atoi(fields[0])
		if err != nil || totalCredits < 0 || totalCredits > 120 {
			return sdk.Error("既有累计学分数值异常")
		}
		courseCount, err = strconv.Atoi(fields[1])
		if err != nil || courseCount < 0 || courseCount > 40 {
			return sdk.Error("既有课程门数数值异常")
		}
		if totalCredits == 120 || courseCount == 40 {
			return sdk.Error("学分或课程门数已达封顶上限")
		}
	}

	// 执行有界累加，防止超出培养方案总额度
	nextCredits := totalCredits + addedCredit
	nextCount := courseCount + 1
	if nextCredits > 120 || nextCount > 40 {
		return sdk.Error("累加后超出总学分或课程门数上限")
	}

	nextState := strconv.Itoa(nextCredits) + ":" + strconv.Itoa(nextCount)
	if err := sdk.Instance.PutState(name, id, nextState); err != nil {
		return sdk.Error("更新学分档案失败")
	}
	sdk.Instance.EmitEvent("credit_accumulated", []string{id, courseCode, strconv.Itoa(nextCredits), strconv.Itoa(nextCount)})
	return sdk.Success([]byte(nextState))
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
