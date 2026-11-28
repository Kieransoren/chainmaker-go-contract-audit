package main

import (
	"log"
	"strings"

	"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sandbox"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)

const (
	keyMeta     = "notify_meta"
	fieldOrigin = "origin"
	keyNotified = "quota_notified"
	statusSent  = "sent"
)

// Contract implements a synthetic engineering fixture for quota notification ordering.
type Contract struct{}

func (c *Contract) InitContract() protogo.Response {
	origin, err := sdk.Instance.Origin()
	if err != nil || strings.TrimSpace(origin) == "" {
		return sdk.Error("failed to resolve contract origin")
	}
	if err := sdk.Instance.PutState(keyMeta, fieldOrigin, origin); err != nil {
		return sdk.Error("failed to save origin: " + err.Error())
	}
	return sdk.Success([]byte("init ok"))
}

func (c *Contract) UpgradeContract() protogo.Response {
	return sdk.Success([]byte("upgrade ok"))
}

func (c *Contract) InvokeContract(method string) protogo.Response {
	switch method {
	case "Dispatch":
		return c.dispatch()
	case "GetStatus":
		return c.getStatus()
	default:
		return sdk.Error("unknown method: " + method)
	}
}

func (c *Contract) dispatch() protogo.Response {
	sender, err := sdk.Instance.Sender()
	if err != nil || strings.TrimSpace(sender) == "" {
		return sdk.Error("failed to get sender")
	}
	args := sdk.Instance.GetArgs()
	receiver := strings.TrimSpace(string(args["receiver"]))
	quota := strings.TrimSpace(string(args["quota"]))
	if receiver == "" {
		return sdk.Error("receiver contract is required")
	}
	if quota == "" {
		return sdk.Error("quota is required")
	}
	status, err := sdk.Instance.GetState(keyNotified, sender)
	if err != nil {
		return sdk.Error("failed to get notification status: " + err.Error())
	}
	if status == statusSent {
		return sdk.Error("quota already notified")
	}
	params := map[string][]byte{
		"account": []byte(sender),
		"quota":   []byte(quota),
	}
	resp := sdk.Instance.CallContract(receiver, "notify", params)
	if resp.Status != sdk.OK {
		return sdk.Error("notify call failed: " + resp.Message)
	}
	if err := sdk.Instance.PutState(keyNotified, sender, statusSent); err != nil {
		return sdk.Error("failed to mark sent: " + err.Error())
	}
	return sdk.Success([]byte(statusSent))
}

func (c *Contract) getStatus() protogo.Response {
	args := sdk.Instance.GetArgs()
	account := strings.TrimSpace(string(args["account"]))
	if account == "" {
		return sdk.Error("account is required")
	}
	status, err := sdk.Instance.GetState(keyNotified, account)
	if err != nil {
		return sdk.Error("failed to get notification status: " + err.Error())
	}
	return sdk.Success([]byte(status))
}

func main() {
	if err := sandbox.Start(new(Contract)); err != nil {
		log.Fatal(err)
	}
}
