package main

import (
	"byns/audit/registry"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sandbox"
	"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
	"log"
)

type state struct{}

func (state) Get(ns, key string) ([]byte, error) { return sdk.Instance.GetStateByte(ns, key) }
func (state) Put(ns, key string, b []byte) error { return sdk.Instance.PutStateByte(ns, key, b) }

type AuditRegistry struct{}

func txContext() (registry.Context, error) {
	var c registry.Context
	org, e := sdk.Instance.GetSenderOrgId()
	if e != nil {
		return c, e
	}
	pk, e := sdk.Instance.GetSenderPk()
	if e != nil {
		return c, e
	}
	c.Subject, e = registry.Subject(org, pk)
	if e != nil {
		return c, e
	}
	c.TxID, e = sdk.Instance.GetTxId()
	if e != nil {
		return c, e
	}
	c.Timestamp, e = sdk.Instance.GetTxTimeStamp()
	return c, e
}
func (*AuditRegistry) InitContract() protogo.Response {
	c, e := txContext()
	if e != nil {
		return sdk.Error("CONTEXT_UNAVAILABLE")
	}
	b, e := (registry.Registry{KV: state{}}).Init(c)
	if e != nil {
		return sdk.Error(e.Error())
	}
	return sdk.Success(b)
}
func (*AuditRegistry) UpgradeContract() protogo.Response {
	return sdk.Error("UPGRADE_MIGRATION_NOT_IMPLEMENTED")
}
func (*AuditRegistry) InvokeContract(method string) protogo.Response {
	c, e := txContext()
	if e != nil {
		return sdk.Error("CONTEXT_UNAVAILABLE")
	}
	if method == "whoAmI" {
		return sdk.Success([]byte(c.Subject))
	}
	payload := sdk.Instance.GetArgs()["payload"]
	if len(payload) == 0 || len(payload) > 8192 {
		return sdk.Error("PAYLOAD_REQUIRED_OR_TOO_LARGE")
	}
	b, e := (registry.Registry{KV: state{}}).Handle(c, method, payload)
	if e != nil {
		return sdk.Error(e.Error())
	}
	if method == "anchorReport" || method == "registerRuleSet" || method == "setRuleSetStatus" || method == "setPublisher" {
		sdk.Instance.EmitEvent("AuditRegistryUpdated", []string{method, c.Subject, c.TxID})
	}
	return sdk.Success(b)
}
func main() {
	if e := sandbox.Start(new(AuditRegistry)); e != nil {
		log.Printf("sandbox start failed: %s", e.Error())
	}
}
