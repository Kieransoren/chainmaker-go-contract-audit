// SYNTHETIC_ENGINEERING_FIXTURE
// 长安链 Go SDK 合约样例。采集登记业务与时间、环境、包级内存与数值解析复核示例。
package main

import (
	"errors"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sandbox"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)

const recordNamespace = "measurement_records"

type Contract struct{}

func (c *Contract) InitContract() protogo.Response {
	owner, err := sdk.Instance.Origin()
	if err != nil || owner == "" {
		return sdk.Error("初始化身份不可用")
	}
	if err := sdk.Instance.PutState("fixture_config", "owner", owner); err != nil {
		return sdk.Error("保存管理员身份失败")
	}
	return sdk.Success([]byte("初始化完成"))
}

func (c *Contract) UpgradeContract() protogo.Response {
	return sdk.Success([]byte("升级完成"))
}

func (c *Contract) InvokeContract(method string) protogo.Response {
	switch method {
	case "Record":
		return c.record()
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

func recordID(args map[string][]byte) (string, error) {
	id := strings.TrimSpace(string(args["id"]))
	if len(id) == 0 || len(id) > 64 {
		return "", errors.New("记录编号长度必须为 1 至 64")
	}
	for _, char := range id {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' ||
			char >= '0' && char <= '9' || char == '_' || char == '-') {
			return "", errors.New("记录编号仅接受英文字母、数字、下划线和连字符")
		}
	}
	return id, nil
}

// 采集时间与数量均由交易参数提供，写入值采用统一的十进制表示。
func (c *Contract) record() protogo.Response {
	if err := c.onlyAdmin(); err != nil {
		return sdk.Error(err.Error())
	}
	args := sdk.Instance.GetArgs()
	id, err := recordID(args)
	if err != nil {
		return sdk.Error(err.Error())
	}
	timestamp, err := strconv.ParseInt(string(args["observed_at"]), 10, 64)
	if err != nil || timestamp < 0 || timestamp > 4102444800 {
		return sdk.Error("采集时间须为有效的 Unix 秒数，且不晚于 2100 年起始")
	}
	quantity, err := strconv.ParseInt(string(args["quantity"]), 10, 64)
	if err != nil || quantity < 0 || quantity > 1000000000 {
		return sdk.Error("数量须为 0 至 1000000000 之间的整数")
	}
	value := strconv.FormatInt(timestamp, 10) + ":" + strconv.FormatInt(quantity, 10)
	if err := sdk.Instance.PutState(recordNamespace, id, value); err != nil {
		return sdk.Error("保存采集记录失败")
	}
	return sdk.Success([]byte(value))
}

func (c *Contract) read() protogo.Response {
	id, err := recordID(sdk.Instance.GetArgs())
	if err != nil {
		return sdk.Error(err.Error())
	}
	value, err := sdk.Instance.GetState(recordNamespace, id)
	if err != nil {
		return sdk.Error("读取采集记录失败")
	}
	return sdk.Success([]byte(value))
}

func main() {
	if err := sandbox.Start(new(Contract)); err != nil {
		log.Fatal(err)
	}
}

// 以下片段供静态规则取证。合约入口和账本操作与这些片段没有调用关系。
func sampleClock() time.Time {
	return time.Now()
}

func sampleElapsed(reference time.Time) time.Duration {
	return time.Since(reference)
}

func sampleEnvironment() bool {
	_, present := os.LookupEnv("AUDIT_SOURCE_FIXTURE_MARKER")
	return present
}

var sampleCount uint64

func sampleMemory() {
	sampleCount++
}

func sampleNumber(value string) int {
	number, _ := strconv.Atoi(value)
	return number
}

func sampleLimit(value string) int64 {
	number, _ := strconv.ParseInt(value, 10, 64)
	return number
}
