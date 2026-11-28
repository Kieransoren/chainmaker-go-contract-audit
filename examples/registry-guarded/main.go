package main

import (
	"errors"
	"log"
	"strings"

	"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sandbox"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
)

const (
	keyConfig  = "registry_config"
	fieldAdmin = "admin"
	keyRecord  = "registry_record"
)

// Contract implements a synthetic engineering fixture for registry access control.
type Contract struct{}

func (c *Contract) InitContract() protogo.Response {
	origin, err := sdk.Instance.Origin()
	if err != nil || strings.TrimSpace(origin) == "" {
		return sdk.Error("failed to resolve contract origin")
	}
	if err := sdk.Instance.PutState(keyConfig, fieldAdmin, origin); err != nil {
		return sdk.Error("failed to save admin: " + err.Error())
	}
	return sdk.Success([]byte("init ok"))
}

func (c *Contract) UpgradeContract() protogo.Response {
	return sdk.Success([]byte("upgrade ok"))
}

func (c *Contract) InvokeContract(method string) protogo.Response {
	switch method {
	case "SetRecord":
		return c.setRecord()
	case "GetRecord":
		return c.getRecord()
	default:
		return sdk.Error("unknown method: " + method)
	}
}

func (c *Contract) onlyAdmin() error {
	sender, err := sdk.Instance.Sender()
	if err != nil {
		return errors.New("failed to get sender: " + err.Error())
	}
	admin, err := sdk.Instance.GetState(keyConfig, fieldAdmin)
	if err != nil {
		return errors.New("failed to load admin: " + err.Error())
	}
	if admin == "" {
		return errors.New("admin is not initialized")
	}
	if sender != admin {
		return errors.New("permission denied: caller is not admin")
	}
	return nil
}

func (c *Contract) setRecord() protogo.Response {
	if err := c.onlyAdmin(); err != nil {
		return sdk.Error(err.Error())
	}
	args := sdk.Instance.GetArgs()
	recordKey := strings.TrimSpace(string(args["record_key"]))
	recordVal := string(args["record_value"])
	if recordKey == "" {
		return sdk.Error("record_key is required")
	}
	if err := sdk.Instance.PutState(keyRecord, recordKey, recordVal); err != nil {
		return sdk.Error("failed to put record: " + err.Error())
	}
	stored, err := sdk.Instance.GetState(keyRecord, recordKey)
	if err != nil {
		return sdk.Error("failed to read back record: " + err.Error())
	}
	return sdk.Success([]byte(stored))
}

func (c *Contract) getRecord() protogo.Response {
	args := sdk.Instance.GetArgs()
	recordKey := strings.TrimSpace(string(args["record_key"]))
	if recordKey == "" {
		return sdk.Error("record_key is required")
	}
	val, err := sdk.Instance.GetState(keyRecord, recordKey)
	if err != nil {
		return sdk.Error("failed to get record: " + err.Error())
	}
	return sdk.Success([]byte(val))
}

func main() {
	if err := sandbox.Start(new(Contract)); err != nil {
		log.Fatal(err)
	}
}
